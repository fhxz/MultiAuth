"""Shared synthetic benchmark fixtures. No shares or real face images."""
import hashlib
import json
from pathlib import Path

from .client import load_vector
from .mpc_parameters import load_policy, reference_compare
from .vectors import encode_vector, synthetic_candidate, synthetic_face_encoding

CASES = ("same", "near", "far")
SCHEMA = "face128-synthetic/v1"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generate(root, count):
    if count < 1:
        raise ValueError("positive sample count required")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    manifest = dict(schema=SCHEMA, limit=load_policy()[1], samples=[])
    for i in range(1, count + 1):
        folder = root / f"sample_{i:03}"
        folder.mkdir()
        template = synthetic_face_encoding()
        hashes = {}
        for name in ("registered", *CASES):
            values = template if name == "registered" else synthetic_candidate(template, name)
            path = folder / (name + ".json")
            path.write_text(json.dumps(values, allow_nan=False) + "\n")
            hashes[name] = digest(path)
        manifest["samples"].append(hashes)
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


def pair(root, index, case):
    root = Path(root)
    manifest = json.loads((root / "manifest.json").read_text())
    limit = load_policy()[1]
    if manifest["schema"] != SCHEMA or manifest["limit"] != limit:
        raise ValueError("incompatible synthetic profile")
    if case not in CASES or not 1 <= index <= len(manifest["samples"]):
        raise ValueError("missing sample or unknown case")
    paths, vectors = [], []
    for name in ("registered", case):
        path = root / f"sample_{index:03}" / (name + ".json")
        if digest(path) != manifest["samples"][index-1][name]:
            raise ValueError("sample checksum mismatch")
        paths.append(path)
        vectors.append(encode_vector(load_vector(path)))
    if reference_compare(*vectors, limit) != (case != "far"):
        raise ValueError("unexpected fixture classification")
    return paths
