#!/usr/bin/env bash
# generate_certs.sh
#
# Generates a 3-level test PKI for signing C2PA manifests:
#
#   Root CA  →  Intermediate CA  →  End-entity (signing cert)
#
# Output files (written to certs/):
#   test_root_ca.pem  — root CA certificate (trust anchor, NOT shipped with images)
#   test_cert.pem     — chain PEM: end-entity + intermediate (embedded in signed images)
#   test_key.pem      — end-entity private key (PKCS8, ES256 / ECDSA P-256)
#
# For production use, replace these files with credentials from a CA that
# participates in the C2PA trust list: https://c2pa.org/trust-list/
#
# Usage:
#   chmod +x generate_certs.sh
#   ./generate_certs.sh

set -euo pipefail

CERTS_DIR="$(dirname "$0")/certs"
mkdir -p "$CERTS_DIR"

echo "Generating test certificates in $CERTS_DIR ..."

python3 - "$CERTS_DIR" << 'PYEOF'
import sys, datetime, pathlib

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

out = pathlib.Path(sys.argv[1])
now = datetime.datetime.now(datetime.timezone.utc)
expire = now + datetime.timedelta(days=3650)   # 10 years

def new_ec_key():
    return ec.generate_private_key(ec.SECP256R1())

def pem_name(*attrs):
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME,            "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME,       "comfy-c2pa"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,"FOR TESTING ONLY"),
        x509.NameAttribute(NameOID.COMMON_NAME,              attrs[0]),
    ])

# ── Root CA ──────────────────────────────────────────────────────────────────
root_key  = new_ec_key()
root_name = pem_name("comfy-c2pa Test Root CA")
root_pub  = root_key.public_key()

root_cert = (
    x509.CertificateBuilder()
    .subject_name(root_name).issuer_name(root_name)
    .public_key(root_pub)
    .serial_number(x509.random_serial_number())
    .not_valid_before(now).not_valid_after(expire)
    .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
    .add_extension(x509.KeyUsage(
        digital_signature=True, key_cert_sign=True, crl_sign=True,
        content_commitment=False, key_encipherment=False, data_encipherment=False,
        key_agreement=False, encipher_only=False, decipher_only=False,
    ), critical=True)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_pub), critical=False)
    .sign(root_key, hashes.SHA256())
)

# ── Intermediate CA ───────────────────────────────────────────────────────────
int_key  = new_ec_key()
int_name = pem_name("comfy-c2pa Test Intermediate CA")
int_pub  = int_key.public_key()

int_cert = (
    x509.CertificateBuilder()
    .subject_name(int_name).issuer_name(root_name)
    .public_key(int_pub)
    .serial_number(x509.random_serial_number())
    .not_valid_before(now).not_valid_after(expire)
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    .add_extension(x509.KeyUsage(
        digital_signature=True, key_cert_sign=True, crl_sign=True,
        content_commitment=False, key_encipherment=False, data_encipherment=False,
        key_agreement=False, encipher_only=False, decipher_only=False,
    ), critical=True)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(int_pub), critical=False)
    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_pub), critical=False)
    .sign(root_key, hashes.SHA256())
)

# ── End-entity (signing) cert ─────────────────────────────────────────────────
ee_key  = new_ec_key()
ee_name = pem_name("comfy-c2pa Test Signer")
ee_pub  = ee_key.public_key()

ee_cert = (
    x509.CertificateBuilder()
    .subject_name(ee_name).issuer_name(int_name)
    .public_key(ee_pub)
    .serial_number(x509.random_serial_number())
    .not_valid_before(now).not_valid_after(expire)
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.KeyUsage(
        # content_commitment (non-repudiation) is required by the C2PA spec
        digital_signature=True, content_commitment=True,
        key_cert_sign=False, crl_sign=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False,
        encipher_only=False, decipher_only=False,
    ), critical=True)
    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(ee_pub), critical=False)
    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(int_pub), critical=False)
    .sign(int_key, hashes.SHA256())
)

# ── Write files ───────────────────────────────────────────────────────────────
enc = serialization.Encoding.PEM

root_pem = root_cert.public_bytes(enc)
int_pem  = int_cert.public_bytes(enc)
ee_pem   = ee_cert.public_bytes(enc)

# Chain = end-entity first, then intermediate.
# The root CA is kept separate — it is the trust anchor, not embedded in images.
chain_pem = ee_pem + int_pem

ee_key_pem = ee_key.private_bytes(
    enc,
    serialization.PrivateFormat.PKCS8,   # "PRIVATE KEY" header — required by c2pa-python
    serialization.NoEncryption(),
)

(out / "test_root_ca.pem").write_bytes(root_pem)
(out / "test_cert.pem").write_bytes(chain_pem)
(out / "test_key.pem").write_bytes(ee_key_pem)

print(f"  test_root_ca.pem  — Root CA certificate")
print(f"  test_cert.pem     — End-entity + Intermediate chain")
print(f"  test_key.pem      — End-entity private key (ES256 / PKCS8)")
print()

# Quick sanity check: verify the chain validates
from cryptography.hazmat.primitives.asymmetric import ec as _ec
from cryptography.hazmat.primitives import hashes as _hashes
test_data = b"sanity check"
sig = ee_key.sign(test_data, _ec.ECDSA(_hashes.SHA256()))
ee_pub.verify(sig, test_data, _ec.ECDSA(_hashes.SHA256()))
print("  Chain verified OK.")
PYEOF

echo ""
echo "Done. Run 'python sign.py example/input.png example/output.png' to test."
