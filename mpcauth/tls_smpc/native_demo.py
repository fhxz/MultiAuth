"""Synthetic diagnostic deployment fixtures and local native-process launcher."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from .config import load_cluster, load_node, local_cluster
from .contracts import SessionRequest, Target
from .errors import ConfigurationError, SessionAbortedError
from .native_backend import NativeBackend, default_binary, load_session, write_new_json
from .native_transport import EMPPortMap, make_port_map


def prepare(root, cluster, transport, case="equal", timeout=30):
    """TEST provisioning only: issuer/deployer sees synthetic vectors and all keys.

    Each node directory contains ONLY that node's inputs/private key. Never deploy
    the entire fixture root to a participant. No gateway is contacted.
    """
    if case not in ("equal", "different") or transport.cluster != cluster:
        raise ConfigurationError("invalid diagnostic fixture parameters")
    request = SessionRequest(cluster, "native-smoke", secrets.token_hex(32), secrets.token_hex(32),
        Target("127.0.0.1", 34443, "sms-gateway.example.test", "direct_tls",
               "tls12-ecdhe-rsa-aes128-gcm-sha256-v1"), timeout)
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    write_new_json(root / "cluster.json", cluster.to_dict())
    write_new_json(root / "session.json", request.to_dict())
    write_new_json(root / "emp-ports.json", transport.to_dict())
    issuer = root / "issuer"
    issuer.mkdir(mode=0o700)

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=30)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
            "-keyout", issuer / "ca.key", "-out", issuer / "ca.pem", "-subj", "/CN=native-smoke-test-ca",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (issuer / "ca.key").chmod(0o600)
    # Independently randomized XOR sharings of known synthetic 128-bit values.
    def split(value):
        shares = [secrets.token_bytes(16) for _ in range(cluster.party_count-1)]
        tail = bytearray(value)
        for share in shares:
            for i, byte in enumerate(share):
                tail[i] ^= byte
        return shares + [bytes(tail)]
    left = split(bytes(range(16)))
    right = split(bytes(range(16)) if case == "equal" else bytes([255]) + bytes(range(1, 16)))
    for index, node in enumerate(cluster.participants):
        local = root / node.id
        local.mkdir(mode=0o700)
        (local / "peer-ca.pem").write_bytes((issuer / "ca.pem").read_bytes())
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                "-keyout", local / "node.key", "-out", local / "node.csr", "-subj", "/CN=native-smoke-node")
        (local / "node.key").chmod(0o600)
        (local / "node.ext").write_text("basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\n"
            "subjectAltName=DNS:" + node.tls_server_name + "\n", encoding="ascii")
        openssl("x509", "-req", "-sha256", "-days", "2", "-in", local / "node.csr",
                "-CA", issuer / "ca.pem", "-CAkey", issuer / "ca.key", "-CAcreateserial",
                "-extfile", local / "node.ext", "-out", local / "node.pem")
        write_new_json(local / "node.json", dict(schema="tls-smpc-node/v1", participant_id=node.id,
            listen_host=node.host, peer_ca_file="peer-ca.pem", cert_file="node.pem", key_file="node.key",
            gateway_ca_file="future-gateway-ca.pem", state_dir="state"))
        write_new_json(local / "input.json", dict(left_share=left[index].hex(), right_share=right[index].hex()))
    return request


def run_local(root, binary=None):
    from .config import load_json
    root = Path(root).resolve()
    cluster = load_cluster(root / "cluster.json")
    if any(not node.host.startswith("127.") for node in cluster.participants):
        raise ConfigurationError("local launcher only accepts loopback participants; launch remote nodes manually")
    request = load_session(root / "session.json", cluster)
    transport = EMPPortMap.from_dict(load_json(root / "emp-ports.json"), cluster)
    backends = [NativeBackend(binary or default_binary(cluster.party_count)) for _ in cluster.participants]
    def run(index):
        node = cluster.participants[index]
        local = load_node(root / node.id / "node.json", cluster)
        value = load_json(root / node.id / "input.json")
        return backends[index].run_smoke(request, local, transport,
                                         bytes.fromhex(value["left_share"]), bytes.fromhex(value["right_share"]))
    pool = ThreadPoolExecutor(max_workers=cluster.party_count)
    try:
        futures = [pool.submit(run, i) for i in range(cluster.party_count)]
        results = [future.result() for future in futures]
    finally:
        for backend in backends:
            backend.cancel()
        pool.shutdown(wait=True)
    if len({r["job_id"] for r in results}) != 1 or len({r["diagnostic_equal"] for r in results}) != 1:
        raise SessionAbortedError("diagnostic participant results disagree")
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Real N-party EMP smoke demo; no gateway TLS handshake")
    parser.add_argument("--parties", type=int, default=3)
    parser.add_argument("--case", choices=("equal", "different"), default="equal")
    parser.add_argument("--base-port", type=int, default=35000)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--output-dir", type=Path, help="retain fixtures in a NEW directory")
    parser.add_argument("--prepare-only", action="store_true", help="requires --output-dir; do not launch nodes")
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args(argv)
    temporary = None
    try:
        if args.prepare_only and args.output_dir is None:
            raise ConfigurationError("--prepare-only requires --output-dir")
        cluster = local_cluster(args.parties)
        transport = make_port_map(cluster, args.base_port)
        if not args.prepare_only:
            description = NativeBackend(args.binary or default_binary(args.parties)).describe()
            if description["party_count"] != args.parties:
                raise ConfigurationError("binary participant count mismatch")
        if args.output_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="tls-smpc-native-")
            root = Path(temporary.name) / "run"
        else:
            root = args.output_dir.resolve()
        prepare(root, cluster, transport, args.case, args.timeout)
        if args.prepare_only:
            print("Prepared isolated TEST node fixtures: " + str(root))
            return 0
        results = run_local(root, args.binary)
        expected = args.case == "equal"
        if any(r["diagnostic_equal"] is not expected for r in results):
            raise SessionAbortedError("synthetic MPC result differs from expected test case")
        print(json.dumps(dict(status="completed", party_count=args.parties, diagnostic_equal=expected,
                              tls_session_available=False, results=results), indent=2))
        if args.output_dir:
            print("Retained TEST run: " + str(root))
        return 0
    except (ValueError, OSError, SessionAbortedError, subprocess.SubprocessError) as exc:
        print("native demo error: {}".format(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
