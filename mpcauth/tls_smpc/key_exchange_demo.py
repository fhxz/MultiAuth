"""TEST ONLY: isolated participants plus an ordinary OpenSSL ECDH reference server.

Only this synthetic test harness collects output shares. Production callers use
key_exchange_backend on each participant and feed its local share into the PRF.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from .config import load_cluster, load_json, load_node, local_cluster
from .contracts import SessionRequest, Target
from .errors import ConfigurationError, SessionAbortedError
from .key_exchange import KeyExchangeRequest, validate_point
from .key_exchange_backend import (MASCOTKeyExchangeBackend, MASCOTTransport,
                                   load_operation, sha256_file)
from .native_backend import load_session, write_new_json

SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def openssl(*args):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=30).stdout


def default_spdz_home():
    configured = os.environ.get("TLS_SMPC_SPDZ_HOME")
    return Path(configured) if configured else Path(__file__).resolve().parents[1] / "biometric_auth/runtime/mp-spdz-0.4.3"


def prepare(root, cluster, timeout=180):
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    server = root / "reference-server"
    server.mkdir(mode=0o700)
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", server / "key.pem")
    (server / "key.pem").chmod(0o600)
    der = openssl("pkey", "-in", server / "key.pem", "-pubout", "-outform", "DER")
    if not der.startswith(SPKI_PREFIX) or len(der) != len(SPKI_PREFIX)+65:
        raise ConfigurationError("unexpected OpenSSL P-256 public key encoding")
    point = der[len(SPKI_PREFIX):]
    validate_point(point)
    session = SessionRequest(cluster, "ecdhe-test", secrets.token_hex(32), secrets.token_hex(32),
        Target("127.0.0.1", 34443, "sms-gateway.example.test", "direct_tls",
               "tls12-ecdhe-rsa-aes128-gcm-sha256-v1"), timeout)
    operation = KeyExchangeRequest(session.session_id, cluster.participants[0].id, 0,
                                   secrets.token_hex(32), point, secrets.token_hex(32))
    certs = []
    for i, node in enumerate(cluster.participants):
        directory = root / node.id
        directory.mkdir(mode=0o700)
        credentials = directory / "mascot-credentials"
        credentials.mkdir(mode=0o700)
        cert, key = credentials / ("P{}.pem".format(i)), credentials / ("P{}.key".format(i))
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-sha256", "-days", "2",
                "-subj", "/CN=P{}".format(i), "-addext", "subjectAltName=DNS:P{}".format(i),
                "-addext", "basicConstraints=critical,CA:FALSE",
                "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                "-out", cert, "-keyout", key)
        key.chmod(0o600)
        certs.append(cert)
        # These peer paths are reserved for a future EMP deployment. The ECDHE
        # adapter exclusively uses --credentials and the pinned transport plan.
        write_new_json(directory / "node.json", dict(schema="tls-smpc-node/v1", participant_id=node.id,
            listen_host="0.0.0.0", peer_ca_file="peer-ca.pem", cert_file="node.pem", key_file="node.key",
            gateway_ca_file="gateway-ca.pem", state_dir="state"))
    transport = MASCOTTransport(cluster, tuple(sha256_file(cert) for cert in certs))
    for directory in [root] + [root / node.id for node in cluster.participants]:
        write_new_json(directory / "cluster.json", cluster.to_dict())
        write_new_json(directory / "session.json", session.to_dict())
        write_new_json(directory / "mascot-transport.json", transport.to_dict())
        write_new_json(directory / "operation.json", operation.public_descriptor())
    for node in cluster.participants:
        for cert in certs:
            destination = root / node.id / "mascot-credentials" / cert.name
            if cert != destination:
                shutil.copyfile(cert, destination)
    return session, transport


def reference_secret(root, client_public_key):
    validate_point(client_public_key)
    server = Path(root) / "reference-server"
    public = server / "client.der"
    public.write_bytes(SPKI_PREFIX + client_public_key)
    return openssl("pkeyutl", "-derive", "-inkey", server / "key.pem",
                   "-peerkey", public, "-peerform", "DER")


def run_local(root, spdz_home, cache_dir=None):
    root = Path(root).resolve()
    cluster = load_cluster(root / "cluster.json")
    if any(not node.host.startswith("127.") for node in cluster.participants):
        raise ConfigurationError("demo launcher requires loopback participants")
    session = load_session(root / "session.json", cluster)
    transport = MASCOTTransport.from_dict(load_json(root / "mascot-transport.json"), cluster)
    backends = [MASCOTKeyExchangeBackend(spdz_home, cache_dir) for _ in cluster.participants]
    # Compile before starting the protocol timer and before spawning any peers.
    plan = backends[0].plan(cluster.party_count)
    def run(i):
        node = cluster.participants[i]
        local = load_node(root / node.id / "node.json", cluster)
        operation = load_operation(root / "operation.json", session, node.id)
        return backends[i].exchange(session, local, transport, root / node.id / "mascot-credentials", operation)
    pool = ThreadPoolExecutor(max_workers=cluster.party_count)
    started = time.monotonic()
    try:
        futures = [pool.submit(run, i) for i in range(cluster.party_count)]
        results = [f.result() for f in futures]
    finally:
        for backend in backends:
            backend.cancel()
        pool.shutdown(wait=True)
    if len({r.client_public_key for r in results}) != 1:
        raise SessionAbortedError("participants disagree on client public key")
    # TEST HARNESS ONLY: independent server derivation is the correctness oracle.
    combined = bytearray(32)
    for result in results:
        for i, byte in enumerate(result.premaster_share):
            combined[i] ^= byte
    if bytes(combined) != reference_secret(root, results[0].client_public_key):
        raise SessionAbortedError("MPC ECDHE differs from ordinary OpenSSL ECDH")
    return dict(status="completed", party_count=cluster.party_count, group="secp256r1",
                openssl_reference_matches=True, client_public_key=results[0].client_public_key.hex(),
                elapsed_seconds=round(time.monotonic()-started, 3),
                programs_digest=plan["programs_digest"], tls_session_available=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description="TEST N-party P-256 ECDHE against OpenSSL; no gateway TLS")
    parser.add_argument("--parties", type=int, default=3)
    parser.add_argument("--base-port", type=int, default=41000)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--cache-dir", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args(argv)
    temporary = None
    try:
        if args.prepare_only and args.output_dir is None:
            raise ConfigurationError("--prepare-only requires --output-dir")
        cluster = local_cluster(args.parties, args.base_port)
        MASCOTKeyExchangeBackend(args.spdz_home, args.cache_dir).plan(args.parties)
        if args.output_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="tls-kex-demo-")
            root = Path(temporary.name) / "run"
        else:
            root = args.output_dir.resolve()
        prepare(root, cluster, args.timeout)
        if args.prepare_only:
            print("Prepared TEST participants in: " + str(root))
        else:
            print(json.dumps(run_local(root, args.spdz_home, args.cache_dir), indent=2))
        if args.output_dir:
            print("Retained TEST fixture: " + str(root))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, SessionAbortedError) as exc:
        print("ECDHE demo error: " + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
