"""Standalone HTTPS SMS simulator with a persistent, LOCAL-ONLY inbox.

No telecom provider is contacted. The TLS endpoint represents the external SMS
provider, not a participant or a TLS-in-SMPC backend. Standard library only.
"""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hmac
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import time

from .certificates import DEFAULT_DIRECTORY, DEFAULT_SERVER_NAME, validate_name
from .receipt import receipt

RUNTIME = Path(__file__).resolve().parent / "runtime"
MAX_BODY_BYTES = 16384
MAX_MESSAGE_CHARS = 1600
SCHEMA_VERSION = 1


class RequestError(ValueError):
    pass


class ConflictError(ValueError):
    pass


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RequestError("duplicate JSON fields")
        result[key] = value
    return result


def parse_request(raw):
    if not raw or len(raw) > MAX_BODY_BYTES:
        raise RequestError("invalid body length")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, ValueError) as exc:
        raise RequestError("invalid UTF-8 JSON") from exc
    if not isinstance(value, dict) or set(value) != {"request_id", "phone_number", "message"}:
        raise RequestError("expected request_id, phone_number and message")
    if not isinstance(value["request_id"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", value["request_id"]):
        raise RequestError("invalid request_id")
    if not isinstance(value["phone_number"], str) or not re.fullmatch(r"\+[1-9][0-9]{6,14}", value["phone_number"]):
        raise RequestError("invalid phone_number")
    message = value["message"]
    if not isinstance(message, str) or not 1 <= len(message) <= MAX_MESSAGE_CHARS:
        raise RequestError("invalid message length")
    # Reject lone surrogates and control characters except common SMS whitespace.
    try:
        message.encode("utf-8")
    except UnicodeError as exc:
        raise RequestError("invalid message encoding") from exc
    if not message.strip() or any(ord(c) < 32 and c not in "\r\n\t" for c in message):
        raise RequestError("invalid message content")
    return value


def load_api_key(path):
    value = Path(path).read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", value):
        raise ValueError("API key file must contain a 32..128 character ASCII test token")
    return value


class Inbox:
    """SQLite transaction makes duplicate requests idempotent, also after restart."""

    def __init__(self, state_dir):
        self.path = Path(state_dir).resolve() / "inbox.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT, 0o600)
        os.close(fd)
        self.path.chmod(0o600)
        with closing(sqlite3.connect(str(self.path), timeout=5)) as db, db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, SCHEMA_VERSION):
                raise ValueError("unsupported mock inbox schema")
            db.execute("""CREATE TABLE IF NOT EXISTS messages (
                request_id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL UNIQUE,
                phone_number TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""")
            db.execute("PRAGMA user_version = {}".format(SCHEMA_VERSION))

    def submit(self, value):
        # Validate here as well as at the HTTP boundary, for direct test callers.
        value = parse_request(json.dumps(value, ensure_ascii=True).encode("utf-8"))
        with closing(sqlite3.connect(str(self.path), timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT message_id, phone_number, message FROM messages WHERE request_id = ?",
                             (value["request_id"],)).fetchone()
            if row:
                if (row[1], row[2]) != (value["phone_number"], value["message"]):
                    raise ConflictError("request_id already used for different content")
                message_id, duplicate = row[0], True
            else:
                message_id, duplicate = "sms_" + secrets.token_hex(16), False
                db.execute("INSERT INTO messages VALUES (?, ?, ?, ?, ?)",
                           (value["request_id"], message_id, value["phone_number"], value["message"],
                            datetime.now(timezone.utc).isoformat(timespec="milliseconds")))
        return dict(service="mock-sms-gateway", status="stored", request_id=value["request_id"],
                    message_id=message_id, duplicate=duplicate)


def read_inbox(state_dir, request_id=None, limit=100):
    """Local recipient/test operator access, not an HTTP endpoint."""
    path = Path(state_dir).resolve() / "inbox.sqlite3"
    if not path.is_file():
        raise ValueError("inbox does not exist; start the gateway and submit a message first")
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("limit must be in 1..1000")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise ValueError("unsupported mock inbox schema")
        db.row_factory = sqlite3.Row
        query = "SELECT request_id, message_id, phone_number, message, created_at FROM messages"
        params = []
        if request_id is not None:
            query += " WHERE request_id = ?"
            params.append(request_id)
        query += " ORDER BY rowid DESC LIMIT ?"
        return [dict(row) for row in db.execute(query, [*params, limit])]


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MockSMSGateway/1"
    sys_version = ""

    def setup(self):
        self.request.settimeout(self.server.handshake_timeout)
        self.request.do_handshake()
        self.request.settimeout(self.server.request_timeout)
        super().setup()

    def log_message(self, format, *args):
        # Requests, headers and bodies can contain private test material.
        pass

    def send_json(self, status, value):
        data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        # On an early rejection the client may already have sent its body.
        # Discard a bounded, unambiguously framed remainder before close_notify,
        # so unread TLS application records do not turn the response into a reset.
        headers = getattr(self, "headers", None)
        lengths = headers.get_all("Content-Length", []) if headers is not None else []
        if (getattr(self, "command", None) == "POST" and len(lengths) == 1
                and not headers.get_all("Transfer-Encoding") and re.fullmatch(r"[0-9]{1,8}", lengths[0])):
            remaining = int(lengths[0]) - getattr(self, "_body_bytes_read", 0)
            if 0 < remaining <= 4 * MAX_BODY_BYTES:
                try:
                    self.connection.settimeout(1)
                    self.rfile.read(remaining)
                except OSError:
                    pass

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler errors must not reflect request text in HTML.
        self.send_json(code, dict(service="mock-sms-gateway", error="http_error"))

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, dict(service="mock-sms-gateway", status="ready", delivery="simulated"))
        else:
            self.send_json(404, dict(error="not_found"))

    def do_POST(self):
        if self.path != "/v1/sms/send":
            self.send_json(404, dict(error="not_found"))
            return
        authorization = self.headers.get_all("Authorization", [])
        expected = ("Bearer " + self.server.api_key).encode("ascii")
        if len(authorization) != 1 or not hmac.compare_digest(authorization[0].encode("utf-8"), expected):
            self.send_json(401, dict(error="unauthorized"))
            return
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0]):
            self.send_json(400, dict(error="invalid_framing"))
            return
        length = int(lengths[0])
        if not 1 <= length <= MAX_BODY_BYTES:
            self.send_json(413, dict(error="invalid_body_size"))
            return
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
            self.send_json(415, dict(error="unsupported_media_type"))
            return
        try:
            raw = self.rfile.read(length)
            self._body_bytes_read = len(raw)
            if len(raw) != length:
                raise RequestError("incomplete body")
            processing_started = time.perf_counter()
            value = parse_request(raw)
            parsed = time.perf_counter()
            result = self.server.inbox.submit(value)
            stored = time.perf_counter()
        except (socket.timeout, TimeoutError):
            self.send_json(408, dict(error="request_timeout"))
            return
        except RequestError:
            self.send_json(400, dict(error="invalid_request"))
            return
        except ConflictError:
            self.send_json(409, dict(error="request_id_conflict"))
            return
        except sqlite3.Error:
            self.send_json(503, dict(error="storage_unavailable"))
            return
        if self.server.metrics_dir is not None:
            # Only opaque request identity and timings; never body, key or phone.
            path = self.server.metrics_dir/(secrets.token_hex(16)+".json")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as out:
                json.dump(dict(schema="sms-gateway-metrics/v1", request_id=value["request_id"],
                    duplicate=result["duplicate"], parse_seconds=parsed-processing_started,
                    store_seconds=stored-parsed, processing_seconds=stored-processing_started), out)
        if self.headers.get_all("X-MPCAuth-Receipt", []) in (["v1"], ["compact-v1"]):
            # Fixed experimental profile: verify the entire receipt inside MPC.
            # A duplicate never produces a fresh-delivery acknowledgement.
            if result["duplicate"] or re.fullmatch(r"[0-9a-f]{64}", value["request_id"]) is None:
                self.send_json(409, dict(error="receipt_requires_fresh_request"))
            else:
                compact = self.headers.get_all("X-MPCAuth-Receipt") == ["compact-v1"]
                self.close_connection = not compact
                if compact:
                    from .receipt import compact_receipt
                    data=compact_receipt(value["request_id"])
                    size=getattr(self.server,'paper_record_size',len(data))
                    for offset in range(0,len(data),size):self.wfile.write(data[offset:offset+size])
                else:
                    self.wfile.write(receipt(value["request_id"]))
            return
        self.send_json(200 if result["duplicate"] else 201, result)


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, context, inbox, api_key, handshake_timeout=5, request_timeout=5, metrics_dir=None):
        self.context, self.inbox, self.api_key = context, inbox, api_key
        self.handshake_timeout = handshake_timeout
        self.request_timeout = request_timeout
        self.metrics_dir = Path(metrics_dir) if metrics_dir is not None else None
        if self.metrics_dir is not None:
            self.metrics_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        super().__init__(address, GatewayHandler)

    def get_request(self):
        raw, address = super().get_request()
        try:
            # Handshake in the request thread: one idle socket cannot block accept.
            return self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address
        except Exception:
            raw.close()
            raise

    def handle_error(self, request, client_address):
        # TLS rejection/disconnect diagnostics must not contain request material.
        print("gateway connection closed or failed", file=sys.stderr, flush=True)

    def shutdown_request(self, request):
        # Emit TLS close_notify instead of treating a bare TCP close as EOF.
        # unwrap sends our alert, then briefly waits for the peer's alert.
        try:
            request.settimeout(self.request_timeout)
            raw = request.unwrap()
        except (OSError, ValueError):
            pass
        else:
            raw.close()
        finally:
            request.close()


def make_server(host, port, cert_file, key_file, api_key_file, state_dir, handshake_timeout=5, request_timeout=5, metrics_dir=None):
    ipaddress.IPv4Address(host)
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("port must be in 0..65535 (0 chooses an available test port)")
    if type(handshake_timeout) not in (int, float) or not 0 < handshake_timeout <= 3600:
        raise ValueError("handshake-timeout must be finite and in (0, 3600]")
    if type(request_timeout) not in (int, float) or not 0 < request_timeout <= 3600:
        raise ValueError("request-timeout must be finite and in (0, 3600]")
    api_key = load_api_key(api_key_file)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
    context.load_cert_chain(cert_file, key_file)
    return GatewayServer((host, port), context, Inbox(state_dir), api_key, handshake_timeout, request_timeout, metrics_dir)


def https_request(host, port, server_name, ca_file, method, path, body=None, headers=None, timeout=10,
                  tls12=False):
    """Ordinary HTTPS test client: connect by IP, verify DNS SAN/SNI explicitly."""
    validate_name(server_name)
    context = ssl.create_default_context(cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
    connection = HTTPConnection(server_name, port, timeout=timeout)
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        connection.sock = context.wrap_socket(raw, server_hostname=server_name)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read(MAX_BODY_BYTES + 1)
        if len(payload) > MAX_BODY_BYTES:
            raise ValueError("gateway response is too large")
        return response.status, json.loads(payload.decode("utf-8"))
    finally:
        connection.close()
        raw.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local HTTPS mock SMS gateway; sends no real SMS")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run an independent HTTPS gateway process")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=34443)
    serve.add_argument("--cert-file", type=Path, default=DEFAULT_DIRECTORY / "server.pem")
    serve.add_argument("--key-file", type=Path, default=DEFAULT_DIRECTORY / "server.key")
    serve.add_argument("--api-key-file", type=Path, default=DEFAULT_DIRECTORY / "api-key.txt")
    serve.add_argument("--state-dir", type=Path, default=RUNTIME / "sms-gateway")
    serve.add_argument("--metrics-dir", type=Path, help="optional public request-processing measurements")
    serve.add_argument("--paper-tls13", action="store_true", help="fixed TLS13/L=5 experimental record layout")
    serve.add_argument("--handshake-timeout", type=float, default=5,
                       help="TLS handshake seconds (default 5); increase for MPC experiments")
    serve.add_argument("--request-timeout", type=float, default=5,
                       help="HTTP/close timeout seconds (default 5); increase for MPC experiments")
    send = commands.add_parser("send", help="submit synthetic data with an ordinary HTTPS test client")
    send.add_argument("--host", default="127.0.0.1")
    send.add_argument("--port", type=int, default=34443)
    send.add_argument("--server-name", default=DEFAULT_SERVER_NAME)
    send.add_argument("--ca-file", type=Path, default=DEFAULT_DIRECTORY / "ca.pem")
    send.add_argument("--api-key-file", type=Path, default=DEFAULT_DIRECTORY / "api-key.txt")
    send.add_argument("--request-file", type=Path, required=True)
    send.add_argument("--tls12", action="store_true", help="exercise the planned TLS 1.2 cipher suite")
    inbox = commands.add_parser("inbox", help="read plaintext simulated SMS locally, not over HTTP")
    inbox.add_argument("--state-dir", type=Path, default=RUNTIME / "sms-gateway")
    inbox.add_argument("--request-id")
    inbox.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            with make_server(args.host, args.port, args.cert_file, args.key_file,
                             args.api_key_file, args.state_dir, args.handshake_timeout, args.request_timeout, args.metrics_dir) as server:
                if args.paper_tls13:
                    server.context.minimum_version=server.context.maximum_version=ssl.TLSVersion.TLSv1_3
                    server.context.num_tickets=0
                    server.paper_record_size=47
                print(json.dumps(dict(service="mock-sms-gateway", status="listening",
                                      host=server.server_address[0], port=server.server_address[1],
                                      delivery="simulated")), flush=True)
                server.serve_forever(poll_interval=0.2)
            return 0
        if args.command == "inbox":
            print(json.dumps(dict(service="mock-sms-gateway", messages=read_inbox(
                args.state_dir, args.request_id, args.limit)), ensure_ascii=False, indent=2))
            return 0
        with args.request_file.open("rb") as handle:
            raw = handle.read(MAX_BODY_BYTES + 1)
        parse_request(raw)
        status, result = https_request(args.host, args.port, args.server_name, args.ca_file,
            "POST", "/v1/sms/send", raw, {"Content-Type": "application/json",
            "Authorization": "Bearer " + load_api_key(args.api_key_file)}, tls12=args.tls12)
        print(json.dumps(dict(http_status=status, **result), indent=2))
        return 0 if status in (200, 201) else 2
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, sqlite3.Error, HTTPException) as exc:
        print("mock SMS gateway error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
