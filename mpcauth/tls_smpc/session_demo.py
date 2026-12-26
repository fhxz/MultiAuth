"""Local collective TLS experiment or independent node health-request client.

No application plaintext is reconstructed, even in the local demonstration.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from .api import open_session
from .config import load_cluster, load_json, load_node, local_cluster
from .contracts import PublicBytes, ReadRequest, Target, WriteRequest
from .coordination.demo import prepare
from .handshake.policy import RECORD_PROFILE
from .key_exchange_backend import MASCOTKeyExchangeBackend, MASCOTTransport
from .key_exchange_demo import default_spdz_home
from .native_backend import load_session, write_new_json
from .native_transport import EMPPortMap, make_port_map
from .session_backend import CollectiveTLSBackend


def run_node(directory, spdz_home):
    directory = Path(directory)
    cluster = load_cluster(directory / "cluster.json")
    request = load_session(directory / "session.json", cluster)
    local = load_node(directory / "node.json", cluster)
    backend = CollectiveTLSBackend(spdz_home,
        MASCOTTransport.from_dict(load_json(directory / "mascot-transport.json"), cluster),
        directory / "mascot-credentials", EMPPortMap.from_dict(load_json(directory / "emp-transport.json"), cluster))
    started = time.monotonic()
    connection = None
    try:
        connection = open_session(request, local, backend)
        opened = time.monotonic()
        message = b"GET /health HTTP/1.1\r\nHost: " + request.target.server_name.encode() + b"\r\nConnection: close\r\n\r\n"
        connection.write(WriteRequest(request.session_id, local.participant_id, 0, (PublicBytes(message),)))
        sequence, received = 1, 0
        while True:
            result = connection.read(ReadRequest(request.session_id, sequence, 512))
            received += len(result.share)
            sequence += 1
            if result.eof:
                break
        connection.close()
        return dict(status="closed", tls_handshake_completed=True, participant_id=local.participant_id,
            authenticated_response_bytes=received, authenticated_eof=True, application_plaintext_opened=False,
            handshake_seconds=round(opened-started, 3), total_seconds=round(time.monotonic()-started, 3))
    finally:
        if connection is not None and connection.state not in ("CLOSED", "ABORTED"):
            connection.abort("demo_cleanup")
        backend.cancel()


def main(argv=None):
    from test_services.certificates import generate
    from test_services.demo import wait_address, stop
    parser = argparse.ArgumentParser(description="Real N-party TLS handshake and encrypted gateway health request; no SMS")
    parser.add_argument("--parties", type=int, default=3)
    parser.add_argument("--base-port", type=int, default=42000)
    parser.add_argument("--emp-base-port", type=int, default=35000)
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--node-dir", type=Path, help="run just this provisioned node in an independent process")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--gateway-port", type=int, default=34443)
    args = parser.parse_args(argv)
    temporary = process = None
    try:
        if args.node_dir:
            print(json.dumps(run_node(args.node_dir, args.spdz_home), indent=2))
            return 0
        if args.prepare_only and args.output_dir is None:
            raise ValueError("--prepare-only requires --output-dir")
        cluster = local_cluster(args.parties, args.base_port)
        emp = make_port_map(cluster, args.emp_base_port)
        MASCOTKeyExchangeBackend(args.spdz_home).plan(args.parties)
        if args.output_dir is None:
            temporary = tempfile.TemporaryDirectory(prefix="tls-session-demo-")
            root = Path(temporary.name)/"demo"
        else:
            root = args.output_dir.resolve()
        root.mkdir(parents=True, exist_ok=False, mode=0o700)
        gateway = root/"gateway"; generate(gateway)
        with (root/"gateway.log").open("w") as log:
            host, port = "127.0.0.1", args.gateway_port
            if not args.prepare_only:
                process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve", "--port", "0",
                    "--cert-file", str(gateway/"server.pem"), "--key-file", str(gateway/"server.key"),
                    "--api-key-file", str(gateway/"api-key.txt"), "--state-dir", str(root/"gateway-state"),
                    "--handshake-timeout", str(args.timeout), "--request-timeout", str(args.timeout)],
                    cwd=Path(__file__).resolve().parents[1], stdout=log, stderr=subprocess.STDOUT)
                host, port = wait_address(process, root/"gateway.log")
            target = Target(host, port, "sms-gateway.example.test", "direct_tls", RECORD_PROFILE)
            prepare(root/"nodes", cluster, target, gateway/"ca.pem", args.timeout)
            for node in cluster.participants:
                write_new_json(root/"nodes"/node.id/"emp-transport.json", emp.to_dict())
            if args.prepare_only:
                print("Prepared independent node bundles: " + str(root))
            else:
                with ThreadPoolExecutor(max_workers=args.parties) as pool:
                    nodes = list(pool.map(lambda p: run_node(root/"nodes"/p.id, args.spdz_home), cluster.participants))
                print(json.dumps(dict(status="completed", party_count=args.parties, nodes=nodes), indent=2))
        return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("collective TLS demo failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2
    finally:
        if process is not None:
            stop(process)
        if temporary is not None:
            temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
