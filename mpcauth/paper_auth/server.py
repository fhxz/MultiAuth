"""One TLS server process that stores only its own q,a hash shares.

Authentication records are consumed by a local AG-MPC child after the peer
barrier. Python never reconstructs either hash, and returns only the bound result.
"""

import argparse
import fcntl
from datetime import datetime, timezone
import json
import secrets
import signal
import threading
from pathlib import Path
import socketserver
import ssl
import sys
from typing import Dict, Mapping, Optional, Sequence

from .protocol import (
    PROTOCOL_VERSION,
    DEFAULT_CONFIG,
    DEFAULT_RUNTIME,
    MAX_MESSAGE_BYTES,
    ProtocolError,
    decode_json_line,
    decode_share,
    encode_json_line,
    load_cluster,
    validate_identifier,
    validate_request_common,
    validate_username,
    write_json_atomic,
)
from .coordinator import Coordinator
from .mpc_bridge import MPCBridge
from .console import PhaseLog, emit, print_shares


RECORD_SCHEMA = "paper-auth-server-record/v3"
PENDING_SCHEMA = "paper-auth-pending-round/v2"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ServerStore:
    """Filesystem store owned by exactly one server process."""

    def __init__(self, state_dir: Path, server_id: str, server_index: int):
        self.state_dir = state_dir
        self.server_id = server_id
        self.server_index = server_index
        self._lock = threading.RLock()

    def _record_path(self, username: str) -> Path:
        return self.state_dir / "users" / (username + ".json")

    def _pending_path(self, username: str, round_id: str) -> Path:
        return self.state_dir / "pending" / username / (round_id + ".json")

    @staticmethod
    def _load(path: Path) -> Dict[str, object]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ProtocolError("stored server record is unreadable") from exc
        if not isinstance(value, dict):
            raise ProtocolError("stored server record is invalid")
        return value

    def enroll(self, message: Mapping[str, object]) -> Dict[str, object]:
        with self._lock:
            return self._enroll(message)

    def _enroll(self, message: Mapping[str, object]) -> Dict[str, object]:
        username = validate_username(message.get("username"))
        credential_id = validate_identifier(message.get("credential_id"), "credential_id")
        enrollment_id = validate_identifier(message.get("enrollment_id"), "enrollment_id")
        question_share = decode_share(message.get("question_hash_share_b64"), "question_hash_share_b64")
        answer_share = decode_share(message.get("answer_hash_share_b64"), "answer_hash_share_b64")
        record_path = self._record_path(username)
        replacing = record_path.exists()
        if replacing:
            existing = self._load(record_path)
            same = (
                existing.get("credential_id") == credential_id
                and existing.get("enrollment_id") == enrollment_id
                and existing.get("question_hash_share_b64") == message.get("question_hash_share_b64")
                and existing.get("answer_hash_share_b64") == message.get("answer_hash_share_b64")
            )
            if same:
                return {"status": "already_enrolled"}
            if existing.get("enrollment_id") == enrollment_id:
                raise ProtocolError("enrollment id reused with different inputs")

        # Decode before writing so malformed shares cannot replace valid records.
        del question_share, answer_share
        write_json_atomic(
            record_path,
            {
                "schema": RECORD_SCHEMA,
                "created_at": utc_now(),
                "registration_id": secrets.token_hex(16),
                "enrollment_id": enrollment_id,
                "credential_id": credential_id,
                "username": username,
                "server_id": self.server_id,
                "server_index": self.server_index,
                "hash_algorithm": "sha256",
                "question_hash_share_b64": message["question_hash_share_b64"],
                "answer_hash_share_b64": message["answer_hash_share_b64"],
            },
        )
        return {"status": "replaced" if replacing else "enrolled"}

    def authenticate(self, message: Mapping[str, object]) -> Dict[str, object]:
        with self._lock:
            return self._authenticate(message)

    def _authenticate(self, message: Mapping[str, object]) -> Dict[str, object]:
        username = validate_username(message.get("username"))
        credential_id = validate_identifier(message.get("credential_id"), "credential_id")
        round_id = validate_identifier(message.get("round_id"), "round_id")
        enrollment_id = validate_identifier(message.get("enrollment_id"), "enrollment_id")
        question_share = decode_share(message.get("question_hash_share_b64"), "question_hash_share_b64")
        answer_share = decode_share(message.get("answer_hash_share_b64"), "answer_hash_share_b64")
        registration = self._load(self._record_path(username))
        if registration.get("schema") != RECORD_SCHEMA or registration.get("credential_id") != credential_id:
            raise ProtocolError("credential is not registered for this username")
        if registration.get("enrollment_id") != enrollment_id:
            raise ProtocolError("enrollment batch does not match current registration")

        pending_path = self._pending_path(username, round_id)
        if pending_path.exists():
            existing = self._load(pending_path)
            if existing.get("registration_id") != registration.get("registration_id"):
                raise ProtocolError("round belongs to an older registration; use a fresh round id")
            same = (
                existing.get("question_hash_share_b64") == message.get("question_hash_share_b64")
                and existing.get("answer_hash_share_b64") == message.get("answer_hash_share_b64")
            )
            if not same:
                raise ProtocolError("round id was reused with different shares")
            return {"status": "already_pending"}

        del question_share, answer_share
        write_json_atomic(
            pending_path,
            {
                "schema": PENDING_SCHEMA,
                "registration_id": registration.get("registration_id"),
                "enrollment_id": enrollment_id,
                "created_at": utc_now(),
                "round_id": round_id,
                "credential_id": credential_id,
                "username": username,
                "server_id": self.server_id,
                "question_hash_share_b64": message["question_hash_share_b64"],
                "answer_hash_share_b64": message["answer_hash_share_b64"],
            },
        )
        return {"status": "pending_mpc"}


class ServerApplication:
    def __init__(self, store: ServerStore, coordinator):
        self.store = store
        self.coordinator = coordinator

    def handle(self, message: Mapping[str, object]) -> Dict[str, object]:
        validate_request_common(message)
        operation = message.get("operation")
        if operation == "enroll":
            result = self.coordinator.enroll(message)
        elif operation == "authenticate":
            result = self.coordinator.authenticate(message)
        else:
            raise ProtocolError("unsupported operation")
        return {
            "version": PROTOCOL_VERSION,
            "ok": True,
            "operation": operation,
            "server_id": self.store.server_id,
            "credential_id": message["credential_id"],
            "enrollment_id": message["enrollment_id"],
            **result,
        }


class TLSJSONRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        phase = None
        message = None
        try:
            message = decode_json_line(self.rfile.readline(MAX_MESSAGE_BYTES + 1))
            if message.get("operation") in ("enroll", "authenticate"):
                node = self.server.application.store.server_id
                phase = PhaseLog(message["operation"], "[{}] ".format(node))
                emit("[{}] 用户 IP:端口：{}:{}".format(node, *self.client_address),
                     "[{}] 服务器 IP:端口：{}:{}".format(node, *self.connection.getsockname()))
            response = self.server.application.handle(message)  # type: ignore[attr-defined]
            response["client_endpoint"] = {"host": self.client_address[0], "port": self.client_address[1]}
            print_shares(response["server_id"], message,
                         "注册" if message["operation"] == "enroll" else "认证候选")
        except (ProtocolError, OSError) as exc:
            response = {"version": PROTOCOL_VERSION, "ok": False, "error": str(exc)}
        try:
            self.wfile.write(encode_json_line(response))
            self.wfile.flush()
        except OSError:
            pass
        finally:
            if phase is not None:
                status = "completed"
                if message["operation"] == "authenticate":
                    status = ("accepted" if response.get("accepted") is True else "rejected") \
                        if response.get("status") == "completed" else "aborted"
                phase.finish(status, response.get("error"))


class PeerRequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            message = decode_json_line(self.rfile.readline(MAX_MESSAGE_BYTES + 1))
            response = self.server.application.handle_peer(message, self.connection.getpeercert())
        except (ProtocolError, OSError) as exc:
            response = {"version": PROTOCOL_VERSION, "ok": False, "error": str(exc)}
        try:
            self.wfile.write(encode_json_line(response))
        except OSError:
            pass


class TLSJSONServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, context, application, handler=TLSJSONRequestHandler):
        self.context = context
        self.application = application
        super().__init__(address, handler)

    def get_request(self) -> object:
        connection, address = super().get_request()
        connection.settimeout(10)
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise


def parser() -> argparse.ArgumentParser:
    command_parser = argparse.ArgumentParser(description="Run one paper_auth TLS server node.")
    command_parser.add_argument("--config", default=DEFAULT_CONFIG, type=Path)
    command_parser.add_argument("--server-id", required=True)
    command_parser.add_argument("--state-dir", type=Path, help="default: runtime/server-state/<server-id>")
    command_parser.add_argument("--cert-file", type=Path, help="default: runtime/certs/<server-id>.pem")
    command_parser.add_argument("--key-file", type=Path, help="default: runtime/certs/<server-id>.key")
    command_parser.add_argument("--ca-file", type=Path, help="default: ca.pem beside node certificate")
    command_parser.add_argument("--mpc-binary", type=Path, help="default: build/bin/paper_auth_mpc_<N>")
    command_parser.add_argument("--ready-timeout", type=float, default=30)
    command_parser.add_argument("--mpc-timeout", type=float, default=120)
    return command_parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = parser().parse_args(argv)
    try:
        cluster = load_cluster(arguments.config)
        server_id = validate_identifier(arguments.server_id, "server_id")
        endpoint = next((item for item in cluster["servers"] if item["server_id"] == server_id), None)
        if endpoint is None:
            raise ProtocolError("server_id is absent from the cluster configuration")
        state_dir = arguments.state_dir or DEFAULT_RUNTIME / "server-state" / server_id
        cert_file = arguments.cert_file or DEFAULT_RUNTIME / "certs" / (server_id + ".pem")
        key_file = arguments.key_file or DEFAULT_RUNTIME / "certs" / (server_id + ".key")
        ca_file = arguments.ca_file or cert_file.parent / "ca.pem"
        binary = arguments.mpc_binary or Path(__file__).resolve().parents[1] / "build" / "bin" / ("paper_auth_mpc_" + str(cluster["server_count"]))
        if arguments.ready_timeout <= 0 or arguments.mpc_timeout <= 0:
            raise ProtocolError("timeouts must be positive")
        state_dir.mkdir(parents=True, exist_ok=True)
        state_lock = (state_dir / "server.lock").open("a")
        fcntl.flock(state_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_file), str(key_file))
        peer_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(ca_file))
        peer_context.verify_mode = ssl.CERT_REQUIRED
        peer_context.load_cert_chain(str(cert_file), str(key_file))
        store = ServerStore(state_dir, endpoint["server_id"], endpoint["server_index"])
        bridge = MPCBridge(cluster, endpoint, binary, ca_file, cert_file, key_file, arguments.mpc_timeout)
        coordinator = Coordinator(store, cluster, endpoint, bridge, arguments.ready_timeout)
        application = ServerApplication(store, coordinator)
        def terminate(signum, frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM, terminate)
        with TLSJSONServer((endpoint["listen_host"], endpoint["peer_control_port"]), peer_context,
                           coordinator, PeerRequestHandler) as peers, \
                TLSJSONServer((endpoint["listen_host"], endpoint["port"]), context, application) as server:
            peer_thread = threading.Thread(target=peers.serve_forever, daemon=True)
            peer_thread.start()
            try:
                emit("[{}] 服务器 IP:端口：{}:{}".format(server_id, endpoint["host"], endpoint["port"]))
                server.serve_forever()
            finally:
                coordinator.close()
                peers.shutdown()
                peer_thread.join()
        return 0
    except KeyboardInterrupt:
        return 0
    except (OSError, ProtocolError, ssl.SSLError) as exc:
        print("paper_auth server error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
