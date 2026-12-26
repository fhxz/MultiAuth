"""Node-local TLS share storage with optional MASCOT completion."""

import argparse
import base64
from contextlib import contextmanager
import fcntl
import os
import math
import subprocess
from pathlib import Path
import secrets
import signal
import socketserver
import ssl
import sys
import threading

from .console import Phase, emit, now, print_share
from .protocol import (DEFAULT_CONFIG, RUNTIME, PROTOCOL, MAX_MESSAGE_BYTES, ProtocolError,
                       load_cluster, load_json, write_json, validate_request, encode_message, decode_message,
                       identifier, cluster_id)
from .vectors import PROFILE, unpack_share


class Store:
    def __init__(self, root, cluster, endpoint):
        self.root, self.cluster, self.endpoint = Path(root), cluster, endpoint
        self.lock = threading.RLock()

    def registration_path(self, username, credential_id):
        return self.root / "registrations" / username / (credential_id + ".json")

    def pending_path(self, username, credential_id, round_id):
        return self.root / "pending" / username / credential_id / (round_id + ".json")

    @contextmanager
    def credential_lock(self, username, credential_id):
        """Shared by the TLS process and the local MPC adapter (Linux flock).

        Never wait behind a long MPC run: reject busy credentials explicitly.
        OS locks release on process death; single-use job markers remain.
        """
        identifier(username, "username")
        identifier(credential_id, "credential_id")
        path = self.root / "credential-locks" / username / (credential_id + ".lock")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.lock, path.open("a") as handle:
            os.chmod(path, 0o600)
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ProtocolError("credential busy: local MPC preparation/comparison in progress") from exc
            try:
                yield
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)

    def _mpc_snapshot(self, authentication):
        """Read ONLY this node's stored pair. Caller holds credential_lock."""
        for field in ("username", "credential_id", "enrollment_id", "round_id"):
            identifier(authentication.get(field), field)
        user, credential, round_id = (authentication[k] for k in
                                     ("username", "credential_id", "round_id"))
        registration = load_json(self.registration_path(user, credential))
        candidate = load_json(self.pending_path(user, credential, round_id))
        expected = dict(protocol=PROTOCOL, username=user, credential_id=credential,
                        enrollment_id=authentication["enrollment_id"],
                        cluster_id=cluster_id(self.cluster), encoding=PROFILE,
                        server_id=self.endpoint["server_id"], server_index=self.endpoint["server_index"])
        for record, schema, operation in ((registration, "bio-vector-registration/v1", "enroll"),
                                           (candidate, "bio-vector-candidate/v1", "authenticate")):
            if (not isinstance(record, dict) or record.get("schema") != schema
                    or any(record.get(k) != v for k, v in expected.items())):
                raise ProtocolError("stored MPC input does not match user/node/registration/profile")
            validate_request(dict(record, operation=operation), self.cluster, self.endpoint)
        registration_id = identifier(registration.get("registration_id"), "registration_id")
        if (candidate.get("registration_id") != registration_id or candidate.get("round_id") != round_id
                or candidate.get("status") != "pending_comparison" or candidate.get("accepted") is not None):
            raise ProtocolError("candidate is not pending for this local registration version/round")
        return dict(registration_id=registration_id,
                    registered=unpack_share(base64.b64decode(registration["share_b64"], validate=True)),
                    candidate=unpack_share(base64.b64decode(candidate["share_b64"], validate=True)))

    def handle(self, message):
        validate_request(message, self.cluster, self.endpoint)
        # Store an explicit allowlist: never persist client-supplied complete vectors.
        content = {key: message[key] for key in ("protocol", "username", "credential_id", "enrollment_id",
                    "server_id", "server_index", "cluster_id", "encoding", "share_b64")}
        registration_path = self.registration_path(content["username"], content["credential_id"])
        with self.credential_lock(content["username"], content["credential_id"]):
            if message["operation"] == "enroll":
                status = "enrolled"
                if registration_path.exists():
                    existing = load_json(registration_path)
                    if existing.get("enrollment_id") == content["enrollment_id"]:
                        if any(existing.get(k) != v for k, v in content.items()):
                            raise ProtocolError("enrollment id reused with different data")
                        return self.response(message, "already_enrolled")
                    status = "replaced"
                write_json(registration_path, {**content, "schema": "bio-vector-registration/v1",
                    "registration_id": secrets.token_hex(16), "created_at": now(),
                    "validation": "share_encoding_only"})
            else:
                if not registration_path.exists():
                    raise ProtocolError("no biometric registration for this username/credential")
                registration = load_json(registration_path)
                if (registration.get("schema") != "bio-vector-registration/v1"
                        or any(registration.get(k) != content[k] for k in
                               ("username", "credential_id", "enrollment_id", "cluster_id", "encoding", "server_id", "server_index"))):
                    raise ProtocolError("authentication does not match the current registration batch/profile")
                path = self.pending_path(content["username"], content["credential_id"], message["round_id"])
                content.update(round_id=message["round_id"], registration_id=registration["registration_id"])
                status = "pending_comparison"
                if path.exists():
                    existing = load_json(path)
                    if any(existing.get(k) != v for k, v in content.items()):
                        raise ProtocolError("round id reused with different data or an older registration")
                    status = "already_pending"
                else:
                    write_json(path, {**content, "schema": "bio-vector-candidate/v1", "created_at": now(),
                                     "status": "pending_comparison", "accepted": None})
        return self.response(message, status)

    def response(self, message, status):
        response = {k: message[k] for k in ("protocol", "operation", "username", "credential_id",
                                            "enrollment_id", "server_id", "server_index", "cluster_id")}
        response.update(ok=True, status=status, dimension=128)
        if message["operation"] == "authenticate":
            response.update(round_id=message["round_id"], accepted=None)
        return response


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        phase, error = None, None
        try:
            request = decode_message(self.rfile.readline(MAX_MESSAGE_BYTES + 1))
            if request == {"protocol": PROTOCOL, "operation": "health"}:
                response = {"protocol": PROTOCOL, "ok": True, "status": "ready",
                            "server_id": self.server.store.endpoint["server_id"]}
            elif request.get("operation") == "complete" and self.server.completion:
                response = self.server.completion.complete(request)
            else:
                node = self.server.store.endpoint["server_id"]
                if request.get("operation") in ("enroll", "authenticate"):
                    phase = Phase(request["operation"], "[{}] ".format(node))
                    emit("[{}] 用户 IP:端口：{}:{}".format(node, *self.client_address))
                response = self.server.store.handle(request)
                response["client_endpoint"] = {"host": self.client_address[0], "port": self.client_address[1]}
                emit("[{}] 秘密共享：128 维，本机已存储".format(node))
                if self.server.show_shares:
                    print_share(node, request["share_b64"], request["operation"])
                if request["operation"] == "authenticate":
                    emit("[{}] 认证状态：待联合比较（本阶段未执行比较）".format(node))
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            error = str(exc)
            response = {"protocol": PROTOCOL, "ok": False, "error": error}
        try:
            self.wfile.write(encode_message(response))
            self.wfile.flush()
        except OSError as exc:
            error = "response delivery failed: {}".format(exc)
        finally:
            if phase:
                phase.finish(error)


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    completion = None
    allow_reuse_address = True
    daemon_threads = False

    def __init__(self, address, context, store, show_shares=True):
        self.context, self.store, self.show_shares = context, store, show_shares
        super().__init__(address, Handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except OSError:
            connection.close()
            raise


def main(argv=None):
    parser = argparse.ArgumentParser(description="Store this node's biometric shares and optionally run joint comparisons")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--server-id", required=True)
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument("--cert-file", type=Path)
    parser.add_argument("--key-file", type=Path)
    from .mpc_parameters import DEFAULT_POLICY
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--require-preprocessed", action="store_true")
    parser.add_argument("--identity-dir", type=Path)
    parser.add_argument("--public-certs", type=Path)
    parser.add_argument("--mpc-timeout", type=float, default=1200)
    display = parser.add_mutually_exclusive_group()
    display.add_argument("--show-shares", action="store_true", dest="show_shares",
                         help="print the local 128-element share (default; experiment only)")
    display.add_argument("--hide-sensitive", action="store_false", dest="show_shares",
                         help="hide the local share values")
    parser.set_defaults(show_shares=True)
    args = parser.parse_args(argv)
    if args.require_preprocessed and not args.identity_dir:
        parser.error("--require-preprocessed requires an MPC identity and public certificates")
    if bool(args.identity_dir) != bool(args.public_certs) or not (math.isfinite(args.mpc_timeout) and args.mpc_timeout > 0):
        parser.error("provide both MPC identity and public certs and a positive finite timeout")
    os.umask(0o077)
    try:
        cluster = load_cluster(args.config)
        endpoint = next((s for s in cluster["servers"] if s["server_id"] == args.server_id), None)
        if endpoint is None:
            raise ProtocolError("server id is not in this cluster")
        root = args.state_dir or RUNTIME / "server-state" / args.server_id
        root.mkdir(parents=True, exist_ok=True)
        certificate = args.cert_file or RUNTIME / "certs" / (args.server_id + ".pem")
        key = args.key_file or RUNTIME / "certs" / (args.server_id + ".key")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(certificate), str(key))
        def terminate(signum, frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM, terminate)
        with (root / "server.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with Server((endpoint["listen_host"], endpoint["port"]), context,
                        Store(root, cluster, endpoint), args.show_shares) as server:
                emit("[{}] 生物服务器 IP:端口：{}:{}".format(args.server_id, endpoint["host"], endpoint["port"]))
                if args.identity_dir:
                    from .mpc_store import CompletionService
                    from .mpc_parameters import load_mpc_cluster
                    server.completion = CompletionService(server.store, load_mpc_cluster(args.config),
                                                          args.identity_dir, args.public_certs, args.mpc_timeout,
                                                          require_preprocessed=args.require_preprocessed, policy_path=args.policy)
                server.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError) as exc:
        print("生物服务器错误：{}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
