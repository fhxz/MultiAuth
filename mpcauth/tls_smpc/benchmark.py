"""Local TLS-in-SMPC microbenchmark; NOT a reproduction of the SMTP experiment.

Real independent native MPC processes, one Python orchestration thread per node,
and an ordinary OpenSSL TLS peer. Only synthetic, known test data are used.
Run: python3 -m tls_smpc.benchmark --parties 2 3 4 5 --repeats 3 --output FILE
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import ssl
import statistics
import tempfile
import threading
import time

from test_services.certificates import generate
from .api import open_session
from .config import load_node, local_cluster
from .contracts import LocalShare, ReadRequest, Target, WriteRequest
from .coordination.demo import prepare
from .handshake.policy import RECORD_PROFILE
from .key_exchange_backend import MASCOTKeyExchangeBackend
from .key_exchange_demo import default_spdz_home
from .metrics import Recorder, recording
from .native_backend import default_binary
from .native_transport import make_port_map
from .runtime import CURRENT_RUNTIME, NativeRuntime
from .session_backend import CollectiveTLSBackend


BODY = b"Your MPCAuth passcode is: 123456\r\n"
HEADER = b"From: sender@example.test\r\nTo: alice@example.test\r\nSubject: MPCAuth\r\nX-Padding: "
PAYLOAD = HEADER + b"x" * (131 - len(HEADER) - 4) + b"\r\n\r\n" + BODY
REPLY = b"250 OK\r\n"
assert len(BODY) == 34 and len(PAYLOAD) == 165


def xor_values(values):
    result = bytearray(len(values[0]))
    for value in values:
        if len(value) != len(result):
            raise ValueError("share length mismatch")
        for i, byte in enumerate(value):
            result[i] ^= byte
    return bytes(result)


class Peer:
    """Controlled record peer: no SMTP state machine, DKIM, or external email."""

    def __init__(self, certificates, timeout):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(timeout)
        self.port = self.listener.getsockname()[1]
        self.timeout = timeout
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = self.context.maximum_version = ssl.TLSVersion.TLSv1_2
        self.context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
        self.context.load_cert_chain(certificates / "server.pem", certificates / "server.key")
        self.error = None
        self.result = {}
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            raw, _ = self.listener.accept()
            raw.settimeout(self.timeout)
            with self.context.wrap_socket(raw, server_side=True) as connection:
                received = b""
                while len(received) < len(PAYLOAD):
                    part = connection.recv(len(PAYLOAD) - len(received))
                    if not part:
                        raise ValueError("unexpected EOF")
                    received += part
                if received != PAYLOAD:
                    raise ValueError("TLS peer received incorrect test payload")
                connection.sendall(REPLY)
                self.result = dict(payload_verified=True, received_bytes=len(received),
                    reply_bytes=len(REPLY), cipher=connection.cipher()[0], version=connection.version())
                # Keep the peer open until the separately timed close_notify.
                if connection.recv(1) != b"":
                    raise ValueError("unexpected additional application data")
        except BaseException as exc:
            self.error = type(exc).__name__ + ": " + str(exc)
        finally:
            self.listener.close()


def trial(count, repeat, spdz_home, timeout):
    with tempfile.TemporaryDirectory(prefix="tls-record-benchmark-") as directory:
        root = Path(directory)
        certificates = root / "peer"
        generate(certificates)
        peer = Peer(certificates, timeout)
        cluster = local_cluster(count, 42000)
        emp = make_port_map(cluster, 35000)
        target = Target("127.0.0.1", peer.port, "sms-gateway.example.test", "direct_tls", RECORD_PROFILE)
        session, mascot = prepare(root / "nodes", cluster, target, certificates / "ca.pem", timeout)
        # All probes, compilation and credential generation precede measured work.
        locals_ = [load_node(root / "nodes" / p.id / "node.json", cluster) for p in cluster.participants]
        backends = [CollectiveTLSBackend(spdz_home, mascot,
            root / "nodes" / p.id / "mascot-credentials", emp) for p in cluster.participants]
        shares = [secrets.token_bytes(len(PAYLOAD)) for _ in range(count - 1)]
        shares.append(xor_values([PAYLOAD] + shares))
        barrier = threading.Barrier(count, timeout=timeout)
        reply_shares = [None] * count
        peer.thread.start()

        def worker(index):
            local, backend = locals_[index], backends[index]
            result = dict(participant_id=local.participant_id, phases={})
            runtime = connection = token = None

            def measure(name, operation):
                barrier.wait()
                recorder = Recorder()
                start = time.perf_counter()
                with recording(recorder):
                    value = operation()
                elapsed = time.perf_counter() - start
                result["phases"][name] = dict(wall_seconds=elapsed, metrics=recorder.snapshot())
                barrier.wait()
                if index == 0:
                    print(json.dumps(dict(event="phase", parties=count, repeat=repeat, phase=name,
                        node1_seconds=round(elapsed, 6))), flush=True)
                return value

            try:
                runtime = measure("system_init", lambda: NativeRuntime(session, local, emp, lanes=2))
                result["initialization_metrics"] = runtime.initialization_metrics
                token = CURRENT_RUNTIME.set(runtime)
                connection = measure("handshake", lambda: open_session(session, local, backend))
                measure("data_prepare", lambda: connection.prepare_application_records(
                    (("client", len(PAYLOAD)), ("server", len(REPLY)))))

                def exchange():
                    started = time.perf_counter()
                    connection.write(WriteRequest(session.session_id, local.participant_id, 0,
                        (LocalShare("synthetic-mail", shares[index]),)))
                    result["send_wall_seconds"] = time.perf_counter() - started
                    received = connection.read(ReadRequest(session.session_id, 1, len(REPLY)))
                    if received.eof or len(received.share) != len(REPLY):
                        raise ValueError("unexpected reply framing")
                    reply_shares[index] = received.share

                measure("data_exchange", exchange)
                measure("teardown", connection.close)
                return result
            except BaseException:
                barrier.abort()
                raise
            finally:
                if connection is not None and connection.state not in ("CLOSED", "ABORTED"):
                    connection.abort("benchmark_cleanup")
                if token is not None:
                    CURRENT_RUNTIME.reset(token)
                if runtime is not None:
                    runtime.close()
                backend.cancel()

        try:
            with ThreadPoolExecutor(max_workers=count) as pool:
                nodes = list(pool.map(worker, range(count)))
            peer.thread.join(timeout=30)
            if peer.thread.is_alive() or peer.error:
                raise RuntimeError("benchmark peer failed: " + str(peer.error))
            # Test-only reconstruction of the known, non-sensitive fixed ACK;
            # no traffic keys, application secrets, or shares enter the report.
            if xor_values(reply_shares) != REPLY:
                raise ValueError("decrypted test acknowledgement mismatch")
            return dict(party_count=count, repeat=repeat, peer=peer.result,
                synthetic_reply_verified=True, nodes=nodes,
                wall_seconds={phase: max(n["phases"][phase]["wall_seconds"] for n in nodes)
                    for phase in nodes[0]["phases"]},
                send_wall_seconds=max(n["send_wall_seconds"] for n in nodes))
        finally:
            peer.listener.close()
            for backend in backends:
                backend.cancel()


def summarize(trials):
    result = []
    for count in sorted({row["party_count"] for row in trials}):
        rows = [row for row in trials if row["party_count"] == count]
        phases = {}
        for phase in rows[0]["wall_seconds"]:
            values = [row["wall_seconds"][phase] for row in rows]
            phases[phase] = dict(mean=statistics.mean(values),
                stdev=statistics.stdev(values) if len(values) > 1 else None,
                minimum=min(values), maximum=max(values))
        result.append(dict(party_count=count, samples=len(rows), phases=phases))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parties", nargs="+", type=int, choices=(2, 3, 4, 5), default=[2, 3, 4, 5])
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=1800)
    parser.add_argument("--spdz-home", type=Path, default=default_spdz_home())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.repeats < 1 or args.timeout <= 0:
        parser.error("positive repeats and timeout required")
    if args.output.exists():
        parser.error("output already exists; choose a new file")
    os.environ["TLS_SMPC_METRICS"] = "1"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    report = dict(schema="tls-smpc-record-benchmark/v1", trials=[], summary=[],
        environment=dict(platform=platform.platform(), cpu_count=os.cpu_count(),
            cpu_affinity=sorted(os.sched_getaffinity(0)), openssl=ssl.OPENSSL_VERSION,
            network="single-host loopback; no RTT or bandwidth shaping",
            orchestration="one Python thread per participant; independent native MPC processes"),
        workload=dict(body_bytes=34, send_bytes=165, receive_bytes=8,
            client_records=1, server_records=1, smtp=False, dkim=False,
            tls="TLS 1.2 ECDHE-RSA-AES128-GCM-SHA256", runtime_lanes=2,
            handshake_preprocessing_before_connection=False,
            data_preprocessing_before_exchange=True,
            timing="maximum participant wall time per synchronized phase; trials run serially",
            verification="peer checks all 165 bytes; harness reconstructs only the synthetic fixed ACK"),
        binaries={str(n): hashlib.sha256(default_binary(n).read_bytes()).hexdigest() for n in args.parties})
    for count in args.parties:
        start = time.perf_counter()
        MASCOTKeyExchangeBackend(args.spdz_home).plan(count)
        print(json.dumps(dict(event="compile_cache_ready", parties=count,
            excluded_seconds=time.perf_counter()-start)), flush=True)
        for repeat in range(1, args.repeats + 1):
            report["trials"].append(trial(count, repeat, args.spdz_home, args.timeout))
            report["summary"] = summarize(report["trials"])
            temporary = args.output.with_suffix(args.output.suffix + ".tmp")
            temporary.write_text(json.dumps(report, indent=2) + "\n")
            temporary.replace(args.output)
            print(json.dumps(dict(event="trial_completed", parties=count, repeat=repeat,
                wall_seconds=report["trials"][-1]["wall_seconds"])), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
