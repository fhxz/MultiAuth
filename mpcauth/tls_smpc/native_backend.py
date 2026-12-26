"""Local stdin bridge to a real EMP diagnostic, NOT a gateway TLS backend."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

from .backend import TLSBackend
from .config import ClusterConfig, digest, fields, load_cluster, load_json, load_node
from .contracts import API_VERSION, SessionRequest, Target, hex_digest
from .errors import BackendUnavailableError, ConfigurationError, ContractError, SessionAbortedError
from .native_transport import EMPPortMap, TRANSPORT_SCHEMA, make_port_map
from .metrics import CURRENT, native_metrics

NATIVE_PROTOCOL = "tls-smpc-native-smoke/v1"
PROJECT = Path(__file__).resolve().parents[1]
RESULT_PREFIX = "TLS_SMPC_SMOKE_RESULT "


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def write_new_json(path, value):
    """Exclusive, private publication; state must never silently overwrite a run."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(canonical_json(value) + "\n")
        output.flush()
        # Explicit finite-experiment mode: no restart/recovery of these files.
        # O_EXCL, permissions and one-use state transitions still apply.
        if os.environ.get("TLS_SMPC_EXPERIMENT_NO_FSYNC") != "1":
            os.fsync(output.fileno())


def load_session(path, cluster):
    value = load_json(path)
    fields(value, ("api", "cluster", "application", "task_id", "nonce", "target", "timeout_seconds"), "session")
    if value["api"] != API_VERSION or ClusterConfig.from_dict(value["cluster"]) != cluster:
        raise ConfigurationError("session differs from locally configured cluster/API")
    return SessionRequest(cluster, value["application"], value["task_id"], value["nonce"],
                          Target.from_dict(value["target"]), value["timeout_seconds"])


def parse_result(stdout, returncode, description, request, local, job_id):
    if returncode != 0:
        raise SessionAbortedError("native diagnostic exited unsuccessfully ({})".format(returncode))
    lines = [line[len(RESULT_PREFIX):] for line in stdout.splitlines() if line.startswith(RESULT_PREFIX)]
    if len(lines) != 1:
        raise SessionAbortedError("missing or ambiguous native result")
    try:
        value = json.loads(lines[0])
    except ValueError as exc:
        raise SessionAbortedError("invalid native result JSON") from exc
    expected = dict(description, job_id=job_id, session_id=request.session_id,
                    participant_id=local.participant_id, status="completed")
    if (not isinstance(value, dict) or set(value) != set(expected) | {"diagnostic_equal"}
            or any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items())
            or type(value["diagnostic_equal"]) is not bool):
        raise SessionAbortedError("native result binding mismatch")
    return value


@contextmanager
def node_lock(local):
    root = local.state_dir
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(root / "native.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ContractError("native node is busy; use a new session after it finishes") from exc
        identity = root / "native-identity.json"
        binding = dict(schema="tls-smpc-native-state/v1", participant_id=local.participant_id)
        if identity.exists():
            if load_json(identity) != binding:
                raise ConfigurationError("state directory belongs to another participant")
        else:
            write_new_json(identity, binding)
        yield root
    finally:
        os.close(fd)


class NativeBackend(TLSBackend):
    """Separate describe/run_smoke path; TLSBackend entry points still fail closed."""

    def __init__(self, binary, *, description=None, planner=None):
        self.binary = Path(binary).resolve()
        self._planner = planner
        self._lock = threading.Lock()
        self._process = None
        self._running = False
        self._cancelled = False
        try:
            if description is None:
                probe = subprocess.run([str(self.binary), "--describe"], capture_output=True,
                                       text=True, timeout=10, check=True)
                value = json.loads(probe.stdout)
            else:
                value = dict(description)
            fields(value, ("protocol", "party_count", "input_bytes", "circuit_digest",
                           "transport", "tls_session_available"), "native description")
            if (value["protocol"] != NATIVE_PROTOCOL or type(value["party_count"]) is not int
                    or value["party_count"] < 2 or type(value["input_bytes"]) is not int
                    or value["input_bytes"] != 16 or value["transport"] != TRANSPORT_SCHEMA
                    or value["tls_session_available"] is not False):
                raise ConfigurationError("unsupported native backend description")
            hex_digest(value["circuit_digest"], "circuit_digest")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ConfigurationError("cannot probe compatible native binary: {}".format(self.binary)) from exc
        self.description = value

    def _plan_text(self, command, descriptor):
        if self._planner is not None:
            return self._planner(command, descriptor)
        return subprocess.run([str(self.binary), command], input=canonical_json(descriptor)+"\n",
            capture_output=True, text=True, timeout=30, check=True).stdout

    def capabilities(self):
        raise BackendUnavailableError("native MPC diagnostics are available; gateway TLS-in-SMPC is not implemented")

    def open_session(self, request, local):
        raise BackendUnavailableError("native diagnostics cannot establish a gateway TLS session")

    def describe(self):
        return dict(self.description)

    def cancel(self):
        with self._lock:
            self._cancelled = True
            if self._process is not None:
                self._kill(self._process)

    @staticmethod
    def _kill(process):
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def run_smoke(self, request, local, transport, left_share, right_share):
        """Compare two 128-bit XOR-shared values inside EMP; open only equality."""
        local.validate_for(request.cluster)
        if self.description["party_count"] != request.cluster.party_count:
            raise ConfigurationError("native binary participant count does not match the session")
        if not isinstance(transport, EMPPortMap) or transport.cluster != request.cluster:
            raise ConfigurationError("transport map belongs to another cluster")
        if any(type(share) is not bytes or len(share) != 16 for share in (left_share, right_share)):
            raise ContractError("smoke inputs must be this node's two 16-byte XOR shares")
        for path in (local.peer_ca_file, local.cert_file, local.key_file):
            if not path.is_file():
                raise ConfigurationError("missing local peer TLS credential file")
        with self._lock:
            if self._running:
                raise ContractError("native backend is already running")
            if self._cancelled:
                raise SessionAbortedError("backend was cancelled; create a new instance for a new session")
            self._running = True
        try:
            with node_lock(local) as root:
                return self._run(root, request, local, transport, left_share, right_share)
        finally:
            with self._lock:
                self._running = False

    def _run(self, root, request, local, transport, left_share, right_share):
        public = dict(protocol=NATIVE_PROTOCOL, session=request.to_dict(), session_id=request.session_id,
                      transport=transport.to_dict(), circuit_digest=self.description["circuit_digest"])
        return self._execute(root, request, local, public,
            dict(left_share=left_share.hex(), right_share=right_share.hex()), "--smoke",
            ("native-smoke", request.session_id),
            lambda stdout, code, job_id: parse_result(stdout, code, self.description, request, local, job_id),
            dict(diagnostic_equal=None))

    def _execute(self, root, request, local, public, private, command, state_path, parse_output, extra_status):
        """Shared process lifecycle. Secret outputs are returned only in memory."""
        job_id = digest(public)
        payload = dict(public_json=canonical_json(public), job_id=job_id,
                       local={key: str(getattr(local, key)) for key in
                              ("participant_id", "listen_host", "peer_ca_file", "cert_file", "key_file")},
                       **private)
        encoded = canonical_json(payload) + "\n"
        if len(encoded.encode("ascii")) > 1024*1024:
            raise ContractError("native input exceeds the bounded stdin contract")
        parent = root
        for part in state_path[:-1]:
            parent = parent / part
            parent.mkdir(exist_ok=True, mode=0o700)
        run_dir = parent / state_path[-1]
        try:
            run_dir.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise ContractError("session/operation already consumed (including aborted runs); use a fresh nonce") from exc
        write_new_json(run_dir / "started.json", dict(job_id=job_id, public=public))
        result = dict(protocol=public["protocol"], job_id=job_id, session_id=request.session_id,
                      participant_id=local.participant_id, status="aborted",
                      tls_session_available=False, **extra_status)
        started = time.monotonic()
        process = None
        try:
            log_fd = os.open(str(run_dir / "native.stderr"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(log_fd, "w") as log:
                with self._lock:
                    if self._cancelled:
                        raise SessionAbortedError("diagnostic cancelled before launch")
                    env = dict(os.environ)
                    if CURRENT.get() is not None:
                        env["TLS_SMPC_METRICS"] = "1"
                    process = subprocess.Popen([str(self.binary), command], stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=log, text=True, start_new_session=True, env=env)
                    self._process = process
                try:
                    stdout, _ = process.communicate(encoded, timeout=request.timeout_seconds + 1)
                except subprocess.TimeoutExpired as exc:
                    raise SessionAbortedError("native diagnostic timed out") from exc
            with self._lock:
                if self._cancelled:
                    raise SessionAbortedError("native diagnostic cancelled")
            result = parse_output(stdout, process.returncode, job_id)
            return result
        except (OSError, ValueError) as exc:
            raise SessionAbortedError("native launch/result processing failed") from exc
        finally:
            if process is not None:
                self._kill(process)
                process.communicate()
            with self._lock:
                self._process = None
            result["elapsed_ms"] = (time.monotonic() - started) * 1000
            recorder = CURRENT.get()
            if recorder is not None:
                recorder.add("native.process.seconds", result["elapsed_ms"]/1000)
                recorder.add("native.jobs", 1)
                try:
                    native_metrics((run_dir/"native.stderr").read_text(), recorder)
                except (OSError, ValueError, TypeError):
                    recorder.add("metrics.errors", 1)
            write_new_json(run_dir / "result.json", {k: v for k, v in result.items() if k not in ("share_hex", "private_hex")})


def default_binary(count):
    return PROJECT / "build/bin" / ("tls_smpc_native_" + str(count))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Real N-party MPC diagnostics; gateway TLS is unavailable")
    commands = parser.add_subparsers(dest="command", required=True)
    describe = commands.add_parser("describe")
    describe.add_argument("--parties", type=int, default=3)
    describe.add_argument("--binary", type=Path)
    plan = commands.add_parser("plan-ports")
    plan.add_argument("--config", type=Path, required=True)
    plan.add_argument("--base-port", type=int, default=35000)
    plan.add_argument("--output", type=Path)
    smoke = commands.add_parser("smoke")
    for name in ("config", "node-config", "session-file", "transport-file", "input-file"):
        smoke.add_argument("--" + name, type=Path, required=True)
    smoke.add_argument("--binary", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "describe":
            print(json.dumps(NativeBackend(args.binary or default_binary(args.parties)).describe(), indent=2))
            return 0
        cluster = load_cluster(args.config)
        if args.command == "plan-ports":
            transport = make_port_map(cluster, args.base_port)
            if args.output:
                write_new_json(args.output, transport.to_dict())
            print(json.dumps(dict(transport=transport.to_dict(), channels=transport.channels()), indent=2))
            return 0
        local = load_node(args.node_config, cluster)
        request = load_session(args.session_file, cluster)
        transport = EMPPortMap.from_dict(load_json(args.transport_file), cluster)
        value = load_json(args.input_file)
        fields(value, ("left_share", "right_share"), "local smoke input")
        for key in value:
            if not isinstance(value[key], str) or len(value[key]) != 32:
                raise ContractError("local smoke inputs must each contain 32 hexadecimal characters")
        result = NativeBackend(args.binary or default_binary(cluster.party_count)).run_smoke(
            request, local, transport, bytes.fromhex(value["left_share"]), bytes.fromhex(value["right_share"]))
        print(json.dumps(result, indent=2))
        return 0  # A completed equality=false diagnostic is also a successful execution.
    except (OSError, ValueError, SessionAbortedError) as exc:
        print("native diagnostic error: {}".format(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
