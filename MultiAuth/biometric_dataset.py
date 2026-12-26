"""Generate once with MPCAuth, verify every signed coordinate against Rust."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
DEFAULT = ROOT.parent / "biometric_dataset"
sys.path.insert(0, str(ROOT.parent/"mpcauth"))
from biometric_auth.fixtures import CASES, generate, pair, digest
from biometric_auth.client import load_vector
from biometric_auth.vectors import encode_vector, MODULUS
from biometric_auth.mpc_parameters import load_policy


def verify(folder, binary, count):
    paths = []
    for i in range(1, count+1):
        for case in CASES:
            registered, probe = pair(folder, i, case)
            if case == CASES[0]:
                paths.append(registered)
            paths.append(probe)
    records = subprocess.check_output([binary, *paths], text=True).splitlines()
    limit = load_policy()[1]
    for path, record in zip(paths, records, strict=True):
        expected = [x if x <= MODULUS//2 else x-MODULUS for x in encode_vector(load_vector(path))]
        if json.loads(record) != dict(limit=limit, signed=expected):
            raise ValueError(f"encoding mismatch for {path.name}")
    print(f"MPCAuth/Rust match: {len(paths)} templates, {len(paths)*128} coordinates, threshold {limit}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT)
    parser.add_argument("--count", type=int, default=10)
    args = parser.parse_args()
    if not args.dataset.exists():
        generate(args.dataset, args.count)
    import benchmark
    verify(args.dataset, benchmark.build()["bio_verify"], args.count)
