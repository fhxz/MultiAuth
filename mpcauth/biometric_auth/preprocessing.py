"""Generate and claim one node's input-independent, single-authentication material."""
import argparse
import fcntl
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from .mpc import DEFAULT_SPDZ, compile_program, new_directory
from .mpc_parameters import DEFAULT_POLICY, canonical_digest, load_mpc_cluster, load_policy
from .mpc_store import file_digest, party_index
from .protocol import PACKAGE, RUNTIME, identifier, load_json, write_json
from .vectors import MODULUS


DEFAULT_WIDE_EDABIT = "shared-buffer"


def positive_batch(value):
    value = int(value)
    if not 1 <= value <= 2**31 - 1:
        raise argparse.ArgumentTypeError("batch size must be a positive 32-bit integer")
    return value


def add_offline_option(parser):
    parser.add_argument("--wide-edabit", metavar="MODE", choices=("pooled", "native", "limbs", "aligned", "shared-buffer"), default=DEFAULT_WIDE_EDABIT,
                        help="offline generator for strict 127-bit edaBits (default: %(default)s)")
    parser.add_argument("--offline-batch", type=positive_batch, help="early MASCOT backend batch")
    parser.add_argument("--dabit-batch", type=positive_batch, help="maximum daBits requested per refill")
    parser.add_argument("--limb-batch", type=positive_batch, help="offline batch parameter during short-block generation")
    parser.add_argument("--binary-batch", type=positive_batch, help="offline batch parameter for the final binary stage")


def split_backend():
    home = Path(os.environ.get("BIO_SPDZ_BUILD", PACKAGE.parent / "tls_smpc/runtime/spdz-paper")).resolve()
    if not os.access(home / "mascot-party.x", os.X_OK) or not (home / "libSPDZ.so").is_file():
        raise ValueError("build MP-SPDZ v0.4.3 first with bash scripts/setup_paper_tls.sh")
    return home


def offline_binary():
    home = split_backend()
    output = RUNTIME / ("bio-offline-" + canonical_digest(str(home))[:12] + ".x")
    with output.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        subprocess.run(["make", "-s", "-C", home, "-f", "Makefile", "-f", PACKAGE / "mpc/Makefile.preprocess",
                        f"BIO_OUT={output}", str(output), "AVX_OT=0"], check=True)
    return output


def generate(args):
    cluster, (policy, _) = load_mpc_cluster(args.config), load_policy(args.policy)
    i = party_index(cluster, args.server_id)
    build, program = compile_program(DEFAULT_SPDZ, policy, cluster["server_count"])
    work = new_directory(args.state_dir / "preprocessing" / identifier(args.round_id, "round_id"))
    data = work / "Player-Data"
    data.mkdir(mode=0o700)
    try:
        (work / "Programs").symlink_to(build / "Programs")
        for j in range(cluster["server_count"]):
            shutil.copy2(args.public_certs / f"P{j}.pem", data)
        shutil.copy2(args.identity_dir / f"P{i}.key", data)
        subprocess.run(["openssl", "rehash", data], check=True)
        hosts = work / "hosts"
        hosts.write_text("".join(f"{n['host']}:{n['mpc_port']}\n" for n in cluster["servers"]))
        default_batch = 16384 if args.wide_edabit == "shared-buffer" else 8192
        ten_party = cluster["server_count"] == 10
        mixed_batch = 4096 if ten_party else default_batch
        limb_batch = getattr(args, "limb_batch", None) or mixed_batch
        binary_batch = getattr(args, "binary_batch", None) or mixed_batch
        batch_size = getattr(args, "offline_batch", None) or (1024 if ten_party else default_batch)
        dabit_batch = getattr(args, "dabit_batch", None) or (128 if ten_party else batch_size)
        triple_limit = min(batch_size, 256) if ten_party else 0
        # Allow smaller clusters to use the same bounded OT refills on low-memory hosts.
        if "BIO_TRIPLE_BATCH_LIMIT" in os.environ:
            triple_limit = min(batch_size, positive_batch(os.environ["BIO_TRIPLE_BATCH_LIMIT"]))
        cmd = [args.binary, "-N", str(cluster["server_count"]), "-p", str(i), "-ip", hosts,
               "-P", str(MODULUS), "-S", str(policy["statistical_security"]), "-e", "-b", str(batch_size),
               "-B", "5", program]
        env = dict(os.environ, BIO_WIDE_EDABIT=args.wide_edabit, BIO_LIMB_BATCH=str(limb_batch),
                   BIO_BINARY_BATCH=str(binary_batch), BIO_DABIT_BATCH_LIMIT=str(dabit_batch),
                   BIO_TRIPLE_BATCH_LIMIT=str(triple_limit))
        if ten_party:
            env.setdefault("MALLOC_ARENA_MAX", "2")
        start = time.perf_counter()
        with (work / "offline.log").open("w") as log:
            with subprocess.Popen(cmd, cwd=work, stdout=log, stderr=subprocess.STDOUT,
                                  env=env) as proc:
                try:
                    (work / "generator.pid").write_text(str(proc.pid))
                    proc.wait(timeout=args.timeout)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
                    (work / "generator.pid").unlink(missing_ok=True)
        elapsed = (time.perf_counter() - start) * 1000
        output = (work / "offline.log").read_text()
        matches = re.findall(r"^BIO_OFFLINE_SENT_BYTES=(\d+)$", output, re.MULTILINE)
        if proc.returncode or len(matches) != 1:
            raise ValueError("offline generation failed: " + output[-1200:])
        batches = [dict(requested=int(n), produced=int(k), ms=float(ms))
                   for n, k, ms in re.findall(r"^BIO_DABIT_BATCH (\d+) (\d+) ([\d.eE+-]+)$", output, re.M)]
        files = [dict(width=int(w), count=int(n), ms=float(ms), sent_bytes=int(sent))
                 for w, n, ms, sent in re.findall(r"^BIO_EDABIT_FILE (\d+) (\d+) ([\d.eE+-]+) (\d+)$", output, re.M)]
        unused = re.search(r"^BIO_DABIT_UNUSED (\d+)$", output, re.M)
        stages = {name: dict(calls=int(calls), ms=float(ms), sent_bytes=int(sent))
                  for name, calls, ms, sent in re.findall(
                      r"^BIO_STAGE (\w+) (\d+) ([\d.eE+-]+) (\d+)$", output, re.M)}
        if "native_domains_and_final_checks" not in stages or sum(
                row["sent_bytes"] for row in stages.values()) != int(matches[0]):
            raise ValueError("incomplete offline stage accounting")
        if not unused or not files:
            raise ValueError("missing offline generator statistics")
        material_bytes = sum(path.stat().st_size for path in data.rglob("*")
                             if path.is_file() and not path.is_symlink())
        write_json(work / "profile.json", dict(server_id=args.server_id, wide_edabit=args.wide_edabit,
                   material_file_bytes=material_bytes,
                   triple_batch_limit=triple_limit, dabit_batch=dabit_batch, batch_size=batch_size, limb_batch=limb_batch, binary_batch=binary_batch, stages=stages,
                   round_id=args.round_id, offline_ms=elapsed, offline_sent_bytes=int(matches[0]),
                   batches=batches, edabit_files=files, unused_dabits=int(unused[1])))
        write_json(work / "ready.json", dict(round_id=args.round_id, server_id=args.server_id,
                   cluster=cluster, policy=policy, programs_digest=load_json(build / "build.json")["programs_digest"],
                   online_binary=file_digest(split_backend() / "mascot-party.x"),
                   offline_ms=elapsed, offline_sent_bytes=int(matches[0])), overwrite=False)
    except BaseException:
        shutil.rmtree(data)
        raise


def claim(local, store_root, manifest, node_id):
    round_id = identifier(manifest["authentication"]["round_id"], "round_id")
    work = store_root / "preprocessing" / round_id
    ready = load_json(work / "ready.json")
    expected = dict(round_id=round_id, server_id=node_id, cluster=manifest["cluster"],
                    policy=manifest["policy"], programs_digest=manifest["programs_digest"],
                    online_binary=file_digest(split_backend() / "mascot-party.x"))
    if any(ready.get(k) != v for k, v in expected.items()):
        raise ValueError("preprocessing does not match this round, party, circuit or backend")
    # Atomic and permanent even when an online run crashes; never copy reusable material.
    write_json(work / "consumed.json", dict(job_id=manifest["job_id"]), overwrite=False)
    data = work / "Player-Data"
    try:
        for name, digest in manifest["certificates"].items():
            if file_digest(data / (name + ".pem")) != digest:
                raise ValueError("preprocessing peer identity mismatch")
        # prepare_node created only certificate files here. Move the material atomically.
        shutil.rmtree(local / "Player-Data")
        data.rename(local / "Player-Data")
        write_json(local / "preprocessed.json", ready)
    except BaseException:
        shutil.rmtree(data if data.exists() else local / "Player-Data", ignore_errors=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("config", "state-dir", "identity-dir", "public-certs"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--binary", type=Path, help="prebuilt biometric offline generator")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--server-id", required=True)
    parser.add_argument("--round-id", required=True)
    parser.add_argument("--timeout", required=True, type=float)
    os.umask(0o077)
    add_offline_option(parser)
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("timeout must be positive and finite")
    args.binary = args.binary.resolve() if args.binary else offline_binary()
    generate(args)


if __name__ == "__main__":
    main()
