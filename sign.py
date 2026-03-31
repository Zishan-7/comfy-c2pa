"""
comfy-c2pa — Extract ComfyUI workflow metadata from a PNG and embed it as a
C2PA content credential (c2pa.ai.generative assertion).

Usage:
    python sign.py input.png output.png
"""

import json
import pathlib
import sys
from datetime import datetime, timezone

import c2pa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from PIL import Image

_HERE = pathlib.Path(__file__).parent
_CERT = _HERE / "certs" / "test_cert.pem"
_KEY  = _HERE / "certs" / "test_key.pem"


def _find_node_by_class(workflow: dict, class_type: str) -> dict | None:
    """Return the first node whose class_type matches, or None."""
    for node in workflow.values():
        if isinstance(node, dict) and node.get("class_type") == class_type:
            return node
    return None


def _resolve_link(workflow: dict, ref) -> dict | None:
    """
    ComfyUI wires nodes with [node_id, output_index] lists.
    Follow a single link and return the source node dict, or None.
    """
    if isinstance(ref, list) and len(ref) >= 1:
        return workflow.get(str(ref[0]))
    return None


def extract_comfyui_metadata(png_path: str) -> dict:
    """
    Open *png_path* with Pillow and parse the ComfyUI workflow stored in the
    'prompt' tEXt chunk.  Returns a dict of extracted fields.  All values fall
    back gracefully when a node or key is absent.
    """
    img = Image.open(png_path)
    raw = img.info.get("prompt")
    if not raw:
        raise ValueError(
            f"No 'prompt' tEXt chunk found in {png_path}.\n"
            "Make sure this PNG was saved by ComfyUI."
        )

    workflow: dict = json.loads(raw)

    # seed, steps, cfg, and sampler name are stored directly on KSampler
    ksampler_node = _find_node_by_class(workflow, "KSampler")
    ksampler_inputs = (ksampler_node or {}).get("inputs", {})

    seed         = ksampler_inputs.get("seed")
    steps        = ksampler_inputs.get("steps")
    cfg          = ksampler_inputs.get("cfg")
    sampler_name = ksampler_inputs.get("sampler_name")

    # the prompt text lives in a CLIPTextEncode node wired into KSampler's
    # "positive" input, so we follow the link to get there
    positive_prompt = None
    pos_ref = ksampler_inputs.get("positive")
    pos_node = _resolve_link(workflow, pos_ref)
    if pos_node and pos_node.get("class_type") == "CLIPTextEncode":
        positive_prompt = pos_node.get("inputs", {}).get("text")

    # fallback: if the link couldn't be followed, grab the first CLIPTextEncode
    # with any text (covers non-standard workflow layouts)
    if positive_prompt is None:
        for node in workflow.values():
            if isinstance(node, dict) and node.get("class_type") == "CLIPTextEncode":
                txt = node.get("inputs", {}).get("text", "")
                if txt:
                    positive_prompt = txt
                    break

    ckpt_node = _find_node_by_class(workflow, "CheckpointLoaderSimple")
    model_checkpoint = None
    if ckpt_node:
        model_checkpoint = ckpt_node.get("inputs", {}).get("ckpt_name")

    # collect all LoRA names — workflows can chain multiple LoraLoader nodes
    loras: list[str] = []
    for node in workflow.values():
        if isinstance(node, dict) and node.get("class_type") == "LoraLoader":
            lora_name = node.get("inputs", {}).get("lora_name")
            if lora_name:
                loras.append(lora_name)

    return {
        "positive_prompt":  positive_prompt  or "(not found)",
        "seed":             seed,
        "model_checkpoint": model_checkpoint or "(not found)",
        "loras":            loras,
        "steps":            steps,
        "cfg_scale":        cfg,
        "sampler_name":     sampler_name     or "(not found)",
        "tool":             "ComfyUI",
        "timestamp":        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _load_signer() -> c2pa.Signer:
    """
    Create a C2PA Signer from the bundled test ES256 certificate + key.

    Uses a signing callback so the private key signs data directly via the
    `cryptography` library (already a transitive dependency of c2pa-python).

    For production, replace certs/test_cert.pem and certs/test_key.pem with
    credentials issued by a trusted CA that participates in the C2PA trust list
    (https://c2pa.org/trust-list/).
    """
    if not _CERT.exists() or not _KEY.exists():
        raise FileNotFoundError(
            "Signing certificates not found.\n"
            f"Expected:\n  {_CERT}\n  {_KEY}\n"
        )

    cert_pem = _CERT.read_bytes()
    private_key = load_pem_private_key(_KEY.read_bytes(), password=None)

    def _sign(data: bytes) -> bytes:
        return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

    return c2pa.Signer.from_callback(
        callback=_sign,
        alg=c2pa.C2paSigningAlg.ES256,
        certs=cert_pem.decode(),
        tsa_url=None,   # omit timestamp authority for offline/test signing
    )


def build_manifest(meta: dict) -> dict:
    """
    Assemble the C2PA manifest dict that will be serialised to JSON and handed
    to the Builder.  Two assertions are included:

    • c2pa.ai.generative  — marks the image as AI-generated content and carries
                            the workflow parameters (prompt, seed, model, …).
    • c2pa.actions.v2     — records that this image was *created* by ComfyUI,
                            with the IPTC digital-source-type for trained
                            algorithmic media.
    """
    return {
        "claim_generator": "comfy-c2pa/1.0",
        "title": "ComfyUI Generated Image",
        "assertions": [
            {
                "label": "c2pa.ai.generative",
                "data": {
                    "description": (
                        "Image generated by ComfyUI stable-diffusion pipeline"
                    ),
                    "prompt":            meta["positive_prompt"],
                    "seed":              meta["seed"],
                    "modelId":           meta["model_checkpoint"],
                    "loras":             meta["loras"],
                    "steps":             meta["steps"],
                    "cfgScale":          meta["cfg_scale"],
                    "samplerName":       meta["sampler_name"],
                    "softwareAgent":     meta["tool"],
                    "dateProduced":      meta["timestamp"],
                },
            },
            {
                "label": "c2pa.actions.v2",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "softwareAgent": {"name": "ComfyUI"},
                            "digitalSourceType": (
                                "http://cv.iptc.org/newscodes/digitalsourcetype/"
                                "trainedAlgorithmicMedia"
                            ),
                        }
                    ],
                    "allActionsIncluded": True,
                },
            },
        ],
    }


def sign_png(input_path: str, output_path: str, meta: dict) -> None:
    """Sign *input_path* and write the credentialed PNG to *output_path*."""
    manifest = build_manifest(meta)
    signer   = _load_signer()
    builder  = c2pa.Builder(manifest)
    builder.sign_file(input_path, output_path, signer)


def main() -> None:
    if len(sys.argv) != 3:
        print("Usage: python sign.py input.png output.png", file=sys.stderr)
        sys.exit(1)

    input_path  = sys.argv[1]
    output_path = sys.argv[2]

    if not pathlib.Path(input_path).exists():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)

    print(f"\n Extracting ComfyUI metadata from: {input_path}")
    try:
        meta = extract_comfyui_metadata(input_path)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    print()
    print("  Extracted fields")
    print("  ----------------")
    print(f"  Positive prompt : {meta['positive_prompt']}")
    print(f"  Seed            : {meta['seed']}")
    print(f"  Model           : {meta['model_checkpoint']}")
    print(f"  LoRAs           : {', '.join(meta['loras']) if meta['loras'] else 'none'}")
    print(f"  Steps           : {meta['steps']}")
    print(f"  CFG scale       : {meta['cfg_scale']}")
    print(f"  Sampler         : {meta['sampler_name']}")
    print(f"  Tool            : {meta['tool']}")
    print(f"  Timestamp (UTC) : {meta['timestamp']}")
    print()

    print(f"  Signing  →  {output_path}")
    try:
        sign_png(input_path, output_path, meta)
    except c2pa.C2paError as exc:
        print(f"C2PA error: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"  Done. C2PA manifest embedded in {output_path}\n")


if __name__ == "__main__":
    main()
