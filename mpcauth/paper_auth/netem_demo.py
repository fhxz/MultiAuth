"""Run the local question/answer experiment on isolated, shaped IPv4 links."""
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from experiment_netem import (ip_address, shape, shaped_bytes, child, setup_network, wait_tls,
                              network_parser, validate_network)
from .client import create_random_credential
from .protocol import load_cluster, write_json_atomic
from .worker import initialize

PROJECT = Path(__file__).resolve().parents[1]


def execute(args, root, stack):
    count = args.servers
    cfg, cert = root / "cluster.json", root / "certs"
    initialize(cfg, count, "127.0.0.1", 25000, client_host=ip_address(0))
    cluster = load_cluster(cfg)
    for i, node in enumerate(cluster["servers"], 1):
        node.update(host=ip_address(i), listen_host=ip_address(i))
    write_json_atomic(cfg, cluster)
    cluster = load_cluster(cfg)
    subprocess.run(["bash", PROJECT / "scripts/generate_paper_auth_test_certs.sh", cert, str(count)],
                   check=True, stdout=subprocess.DEVNULL)
    credential = root / "cred.json"
    create_random_credential(credential, 32, 32)
    nodes, inside = setup_network(args, stack, "qa")
    for i, node in enumerate(cluster["servers"], 1):
        name = node["server_id"]
        child(stack, inside(i) + [sys.executable, "-m", "paper_auth.server", "--config", cfg,
              "--server-id", name, "--state-dir", root/name, "--cert-file", cert/(name+".pem"),
              "--key-file", cert/(name+".key")], stdout=subprocess.DEVNULL)
    wait_tls(inside, cluster, cert)
    before = [shaped_bytes(ns, count) for ns in nodes]
    for r in range(1, args.repeats + 1):
        print(f"注册与认证：第 {r}/{args.repeats} 次", flush=True)
        for op in ("enroll", "authenticate"):
            subprocess.run(inside(0) + [sys.executable, "-m", "paper_auth.client", op, "--config", cfg,
                "--username", "alice", "--credential-id", "qa", "--ca-file", cert/"ca.pem",
                "--credential-file", credential, "--receipt-file", root/"receipt.json"], check=True)
    for i, old in enumerate(before):
        delta = shaped_bytes(nodes[i], count) - old
        print(f"{ip_address(i)} 实验期间限速队列发送 {delta} B", flush=True)
        if delta <= 0:
            raise RuntimeError("no measured traffic through an endpoint's shaped classes")


def main():
    parser = network_parser(__doc__, repeats=1)
    args = parser.parse_args()
    validate_network(parser, args)
    if not os.access(PROJECT / f"build/bin/paper_auth_mpc_{args.servers}", os.X_OK):
        parser.error(f"build paper_auth_mpc_{args.servers} first")
    def terminate(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, terminate)
    with tempfile.TemporaryDirectory(prefix="qa-netem-") as tmp, ExitStack() as stack:
        execute(args, Path(tmp), stack)

if __name__ == "__main__":
    main()
