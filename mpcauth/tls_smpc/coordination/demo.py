"""TEST provisioning and local N-party preparation against the independent mock gateway."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from ..config import load_node, local_cluster
from ..contracts import SessionRequest, Target
from ..crypto_backend import NativeCryptoBackend
from ..errors import SessionAbortedError
from ..handshake.policy import PROFILE
from ..key_exchange_backend import MASCOTKeyExchangeBackend, MASCOTTransport, MAX_PARTIES, sha256_file
from ..key_exchange_demo import default_spdz_home, openssl
from ..key_schedule_backend import KeyScheduleBackend
from ..native_backend import default_binary, write_new_json
from ..native_transport import make_port_map
from .coordinator import Coordinator


def prepare(root, cluster, target, gateway_ca, timeout=180):
    if not 2 <= cluster.party_count <= MAX_PARTIES:
        raise ValueError("coordination demo supports 2..16 participants")
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    issuer = root / "issuer"
    issuer.mkdir(mode=0o700)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
        "-keyout", issuer / "ca.key", "-out", issuer / "ca.pem", "-subj", "/CN=coordination-test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    (issuer / "ca.key").chmod(0o600)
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
            "-addext", "keyUsage=critical,digitalSignature,keyEncipherment", "-out", cert, "-keyout", key)
        key.chmod(0o600)
        certs.append(cert)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256", "-keyout", directory / "node.key",
            "-out", directory / "node.csr", "-subj", "/CN="+node.tls_server_name)
        (directory / "node.key").chmod(0o600)
        (directory / "node.ext").write_text("basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\n"
            "subjectAltName=DNS:" + node.tls_server_name + "\n")
        openssl("x509", "-req", "-sha256", "-days", "2", "-in", directory / "node.csr",
            "-CA", issuer / "ca.pem", "-CAkey", issuer / "ca.key", "-CAcreateserial",
            "-extfile", directory / "node.ext", "-out", directory / "node.pem")
        shutil.copyfile(issuer / "ca.pem", directory / "peer-ca.pem")
        shutil.copyfile(gateway_ca, directory / "gateway-ca.pem")
        write_new_json(directory / "node.json", dict(schema="tls-smpc-node/v1", participant_id=node.id,
            listen_host="0.0.0.0", peer_ca_file="peer-ca.pem", cert_file="node.pem", key_file="node.key",
            gateway_ca_file="gateway-ca.pem", state_dir="state"))
    transport = MASCOTTransport(cluster, tuple(sha256_file(cert) for cert in certs))
    session = SessionRequest(cluster, "sms-coordination", secrets.token_hex(32), secrets.token_hex(32), target, timeout)
    for directory in [root] + [root / p.id for p in cluster.participants]:
        write_new_json(directory / "cluster.json", cluster.to_dict())
        write_new_json(directory / "session.json", session.to_dict())
        write_new_json(directory / "mascot-transport.json", transport.to_dict())
    for node in cluster.participants:
        for cert in certs:
            destination = root / node.id / "mascot-credentials" / cert.name
            if destination != cert:
                shutil.copyfile(cert, destination)
    return session, transport


def run_local(root, session, transport, spdz_home, emp_transport=None):
    coordinators = [Coordinator(MASCOTKeyExchangeBackend(spdz_home)) for _ in session.cluster.participants]
    coordinators[0].backend.plan(session.cluster.party_count)
    def run(i):
        node = session.cluster.participants[i]
        local = load_node(root / node.id / "node.json", session.cluster)
        handle = coordinators[i].prepare(session, local, transport, root / node.id / "mascot-credentials")
        if emp_transport is not None:
            backend = KeyScheduleBackend(NativeCryptoBackend(default_binary(session.cluster.party_count)))
            coordinators[i].derive_keys(handle, backend, emp_transport)
        return handle
    started = time.monotonic()
    pool = ThreadPoolExecutor(max_workers=len(coordinators))
    try:
        futures = [pool.submit(run, i) for i in range(len(coordinators))]
        handles = [f.result() for f in futures]
        if len({h.preparation_digest for h in handles}) != 1:
            raise SessionAbortedError("participant preparation results disagree")
        owners = [h for h in handles if h.relay is not None]
        if len(owners) != 1:
            raise SessionAbortedError("exactly one configured relay must own gateway TCP")
        owners[0].relay.assert_waiting_for_client()
        # Only public summaries are collected. No output shares cross the control plane.
        return dict(status="keys_ready" if emp_transport is not None else "ecdhe_ready",
                    party_count=len(handles), gateway_connection_retained=True,
                    tls_session_available=False, elapsed_seconds=round(time.monotonic()-started, 3),
                    nodes=[h.public_summary() for h in handles])
    finally:
        for coordinator in coordinators:
            coordinator.cancel()
        pool.shutdown(wait=True)


def main(argv=None):
    from test_services.certificates import generate, DEFAULT_SERVER_NAME
    from test_services.demo import wait_address, stop
    parser = argparse.ArgumentParser(description="TEST N-party gateway authentication + ECDHE; no Finished or SMS")
    parser.add_argument("--parties", type=int, default=3)
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--derive-keys", action="store_true", help="also send ClientKeyExchange and run the MPC EMS key schedule")
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--gateway-port", type=int, default=34443, help="gateway port for --prepare-only")
    args = parser.parse_args(argv)
    temporary = process = None
    try:
        if args.prepare_only and args.output_dir is None:
            raise ValueError("--prepare-only requires --output-dir")
        cluster = local_cluster(args.parties, args.base_port)
        emp_transport = make_port_map(cluster, args.emp_base_port) if args.derive_keys else None
        if args.derive_keys:
            NativeCryptoBackend(default_binary(args.parties))
        MASCOTKeyExchangeBackend(args.spdz_home).plan(args.parties)
        if args.output_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="tls-coordination-")
            root = Path(temporary.name) / "demo"
        else:
            root = args.output_dir.resolve()
        root.mkdir(parents=True, exist_ok=False, mode=0o700)
        gateway = root / "gateway"
        generate(gateway)
        with (root / "gateway.log").open("w") as log:
            host, port = "127.0.0.1", args.gateway_port
            if not args.prepare_only:
                process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve",
                    "--port", "0", "--cert-file", str(gateway / "server.pem"),
                    "--key-file", str(gateway / "server.key"), "--api-key-file", str(gateway / "api-key.txt"),
                    "--state-dir", str(root / "gateway-state"), "--handshake-timeout", str(min(3600, args.timeout+30))],
                    cwd=Path(__file__).resolve().parents[2], stdout=log, stderr=subprocess.STDOUT)
                host, port = wait_address(process, root / "gateway.log")
            target = Target(host, port, DEFAULT_SERVER_NAME, "direct_tls", PROFILE)
            session, transport = prepare(root / "nodes", cluster, target, gateway / "ca.pem", args.timeout)
            if emp_transport is not None:
                for directory in [root / "nodes"] + [root / "nodes" / p.id for p in cluster.participants]:
                    write_new_json(directory / "emp-transport.json", emp_transport.to_dict())
            if args.prepare_only:
                print("Prepared TEST gateway and isolated node bundles: " + str(root))
            else:
                print(json.dumps(run_local(root / "nodes", session, transport, args.spdz_home, emp_transport), indent=2))
                print("Diagnostic handles closed after verifying retention; no Finished or SMS sent.")
        return 0
    except (ValueError, OSError, SessionAbortedError, subprocess.SubprocessError) as exc:
        print("coordination demo error: " + str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if process is not None:
            stop(process)
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
