from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest

from test_services.certificates import DEFAULT_SERVER_NAME, generate
from test_services.demo import stop, wait_address
from test_services.sms_gateway import (Inbox, MAX_BODY_BYTES, RequestError, https_request,
                                       load_api_key, parse_request, read_inbox, make_server)

PROJECT = Path(__file__).resolve().parents[2]


def message(request_id="test-001"):
    return dict(request_id=request_id, phone_number="+12025550123", message="Synthetic 验证码 0123456789abcdef")


class InputAndStorageTests(unittest.TestCase):
    def test_invalid_handshake_timeout_rejected_before_opening_files_or_sockets(self):
        for value in (0, -1, True, "30", 3601, float("nan"), float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                make_server("127.0.0.1", 0, None, None, None, None, handshake_timeout=value)

    def test_invalid_request_timeout_rejected_before_opening_files_or_sockets(self):
        for value in (0, -1, True, float("nan"), float("inf"), 3601):
            with self.subTest(value=value), self.assertRaises(ValueError):
                make_server("127.0.0.1", 0, None, None, None, None, request_timeout=value)

    def test_one_click_script(self):
        result = subprocess.run(["bash", "scripts/local_sms_gateway_demo.sh"], cwd=PROJECT,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("演示通过", result.stdout)
        self.assertIn("未运行 TLS-in-SMPC", result.stdout)
        self.assertIn("HTTP 201", result.stdout)
        self.assertIn("HTTP 200", result.stdout)

    def test_strict_body_validation(self):
        valid = message()
        self.assertEqual(parse_request(json.dumps(valid).encode()), valid)
        bad_values = [None, [], {}, dict(valid, extra="value")]
        for field, value in (("request_id", "../escape"), ("request_id", "x"*97),
                             ("phone_number", "+0123456789"), ("phone_number", "123456789"),
                             ("phone_number", True), ("message", ""), ("message", "   "),
                             ("message", "x"*1601), ("message", "\x00"), ("message", "\ud800")):
            bad_values.append(dict(valid, **{field: value}))
        for bad in bad_values:
            with self.subTest(value=repr(bad)[:90]), self.assertRaises(RequestError):
                parse_request(json.dumps(bad).encode())
        for raw in (b"", b"{", b"\xff", b"x"*(MAX_BODY_BYTES+1),
                    b'{"request_id":"a","request_id":"b","phone_number":"+12025550123","message":"x"}'):
            with self.assertRaises(RequestError):
                parse_request(raw)

    def test_read_does_not_create_missing_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing"
            with self.assertRaises(ValueError):
                read_inbox(missing)
            self.assertFalse(missing.exists())

    def test_store_concurrent_idempotence_and_file_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "state"
            inbox = Inbox(state)
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: inbox.submit(message()), range(8)))
            self.assertEqual(sum(not r["duplicate"] for r in results), 1)
            self.assertEqual(len({r["message_id"] for r in results}), 1)
            self.assertEqual(len(read_inbox(state)), 1)
            self.assertEqual(inbox.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)


class HTTPSGatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory(prefix="sms-gateway-tests-")
        cls.addClassCleanup(cls.fixture.cleanup)
        cls.certs = Path(cls.fixture.name) / "certs"
        cls.other_certs = Path(cls.fixture.name) / "other-certs"
        generate(cls.certs)
        generate(cls.other_certs)
        cls.api_key = load_api_key(cls.certs / "api-key.txt")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=self.fixture.name)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "state"
        self.process = None
        self.log = None
        self.addCleanup(self.stop_gateway)
        self.start_gateway()

    def start_gateway(self):
        self.log_path = self.root / "gateway.log"
        self.log = self.log_path.open("w", encoding="utf-8")
        self.process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve",
            "--port", "0", "--cert-file", str(self.certs / "server.pem"),
            "--key-file", str(self.certs / "server.key"), "--api-key-file", str(self.certs / "api-key.txt"),
            "--state-dir", str(self.state)], cwd=PROJECT, stdout=self.log, stderr=subprocess.STDOUT)
        try:
            self.host, self.port = wait_address(self.process, self.log_path)
        except Exception as exc:
            raise AssertionError(self.log_path.read_text()) from exc

    def stop_gateway(self):
        if self.process is not None:
            stop(self.process)
            self.process = None
        if self.log is not None:
            self.log.close()
            self.log = None

    def send(self, value=None, headers=None, path="/v1/sms/send", tls12=False):
        body = json.dumps(message() if value is None else value, ensure_ascii=False).encode()
        headers = headers if headers is not None else {
            "Authorization": "Bearer " + self.api_key, "Content-Type": "application/json"}
        return https_request(self.host, self.port, DEFAULT_SERVER_NAME, self.certs / "ca.pem",
                             "POST", path, body, headers, tls12=tls12)

    def test_submit_tls12_and_local_inbox(self):
        status, result = self.send(tls12=True)
        self.assertEqual(status, 201)
        self.assertEqual(result["status"], "stored")
        self.assertFalse(result["duplicate"])
        self.assertNotIn("accepted", result)
        self.assertNotIn("phone_number", result)
        self.assertNotIn("message", result)
        inbox = read_inbox(self.state, "test-001")
        self.assertEqual(len(inbox), 1)
        self.assertEqual(inbox[0]["message"], message()["message"])
        self.assertEqual(inbox[0]["message_id"], result["message_id"])
        log = self.log_path.read_text()
        self.assertNotIn(self.api_key, log)
        self.assertNotIn(message()["phone_number"], log)
        self.assertNotIn(message()["message"], log)

    def test_compact_receipts_frame_two_messages_on_one_tls_connection(self):
        from test_services.receipt import compact_receipt
        context = ssl.create_default_context(cafile=str(self.certs / "ca.pem"))
        with socket.create_connection((self.host, self.port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=DEFAULT_SERVER_NAME) as connection:
                for request_id in ("a"*64, "b"*64):
                    body = json.dumps(message(request_id)).encode()
                    headers = ("POST /v1/sms/send HTTP/1.1\r\nHost: sms-gateway.example.test\r\n"
                        "Authorization: Bearer "+self.api_key+"\r\nContent-Type: application/json\r\n"
                        "X-MPCAuth-Receipt: compact-v1\r\nContent-Length: "+str(len(body))+"\r\n\r\n").encode()
                    connection.sendall(headers+body)
                    expected = compact_receipt(request_id)
                    received = bytearray()
                    while len(received)<len(expected):
                        chunk = connection.recv(len(expected)-len(received))
                        self.assertTrue(chunk, "connection closed between messages")
                        received.extend(chunk)
                    self.assertEqual(bytes(received), expected)
                # Same request cannot be acknowledged as a new successful SMS.
                connection.sendall(headers+body)
                with connection.makefile("rb") as stream:
                    self.assertEqual(int(stream.readline().split()[1]),409)
        self.assertEqual(len(read_inbox(self.state)),2)

    def test_authentication_required_and_no_remote_inbox(self):
        for authorization in (None, "Bearer " + "x"*43, "Basic " + self.api_key):
            headers = {"Content-Type": "application/json"}
            if authorization:
                headers["Authorization"] = authorization
            status, result = self.send(headers=headers)
            self.assertEqual(status, 401)
            self.assertEqual(result["error"], "unauthorized")
        status, _ = https_request(self.host, self.port, DEFAULT_SERVER_NAME, self.certs / "ca.pem",
                                  "GET", "/v1/sms/inbox", headers={"Authorization": "Bearer " + self.api_key})
        self.assertEqual(status, 404)
        self.assertEqual(read_inbox(self.state), [])

    def test_idempotence_conflict_and_restart(self):
        status, original = self.send()
        self.assertEqual(status, 201)
        status, retried = self.send()
        self.assertEqual(status, 200)
        self.assertEqual(retried["message_id"], original["message_id"])
        self.assertTrue(retried["duplicate"])
        for changed in (dict(message(), message="changed"), dict(message(), phone_number="+12025550124")):
            self.assertEqual(self.send(changed)[0], 409)
        self.stop_gateway()
        self.start_gateway()
        status, after_restart = self.send()
        self.assertEqual(status, 200)
        self.assertEqual(after_restart["message_id"], original["message_id"])
        self.assertEqual(len(read_inbox(self.state)), 1)

    def test_concurrent_https_retry(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: self.send(), range(6)))
        self.assertEqual(sum(status == 201 for status, _ in results), 1)
        self.assertTrue(all(status in (200, 201) for status, _ in results))
        self.assertEqual(len({value["message_id"] for _, value in results}), 1)
        self.assertEqual(len(read_inbox(self.state)), 1)

    def test_invalid_fields_content_type_and_oversized_body(self):
        for value in ({}, dict(message(), message=""), dict(message(), phone_number="wrong"),
                      dict(message(), extra="not-allowed")):
            status, result = self.send(value)
            self.assertEqual(status, 400)
            self.assertEqual(result["error"], "invalid_request")
        self.assertEqual(self.send(headers={"Authorization": "Bearer " + self.api_key,
                                           "Content-Type": "text/plain"})[0], 415)
        # A valid request body with excess JSON whitespace still exceeds the wire limit.
        raw = json.dumps(message()).encode() + b" "*MAX_BODY_BYTES
        status, _ = https_request(self.host, self.port, DEFAULT_SERVER_NAME, self.certs / "ca.pem",
            "POST", "/v1/sms/send", raw, {"Authorization": "Bearer " + self.api_key,
                                         "Content-Type": "application/json"})
        self.assertEqual(status, 413)
        self.assertEqual(read_inbox(self.state), [])

    def raw_http(self, extra_headers, body=b"{}"):
        context = ssl.create_default_context(cafile=str(self.certs / "ca.pem"))
        with socket.create_connection((self.host, self.port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=DEFAULT_SERVER_NAME) as connection:
                packet = ("POST /v1/sms/send HTTP/1.1\r\nHost: sms-gateway.example.test\r\n"
                          "Authorization: Bearer {}\r\nContent-Type: application/json\r\n{}\r\n".format(
                              self.api_key, extra_headers)).encode() + body
                connection.sendall(packet)
                with connection.makefile("rb") as stream:
                    return int(stream.readline().split()[1])

    def test_ambiguous_framing_duplicate_headers_and_json(self):
        self.assertEqual(self.raw_http("Content-Length: 2\r\nContent-Length: 2\r\n"), 400)
        self.assertEqual(self.raw_http("Transfer-Encoding: chunked\r\n"), 400)
        self.assertEqual(self.raw_http("Content-Length: 2\r\nAuthorization: Bearer {}\r\n".format(self.api_key)), 401)
        duplicate = b'{"request_id":"a","request_id":"b","phone_number":"+12025550123","message":"x"}'
        status, _ = https_request(self.host, self.port, DEFAULT_SERVER_NAME, self.certs / "ca.pem",
            "POST", "/v1/sms/send", duplicate, {"Authorization": "Bearer " + self.api_key,
                                               "Content-Type": "application/json"})
        self.assertEqual(status, 400)
        self.assertEqual(read_inbox(self.state), [])

    def test_untrusted_ca_and_wrong_hostname_rejected(self):
        for name, ca in ((DEFAULT_SERVER_NAME, self.other_certs / "ca.pem"),
                         ("wrong.example.test", self.certs / "ca.pem")):
            with self.subTest(name=name, ca=ca), self.assertRaises(ssl.SSLCertVerificationError):
                https_request(self.host, self.port, name, ca, "GET", "/health")
        self.assertEqual(read_inbox(self.state), [])

    def test_health_and_plaintext_connection_rejection(self):
        status, result = https_request(self.host, self.port, DEFAULT_SERVER_NAME,
                                       self.certs / "ca.pem", "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(result["delivery"], "simulated")
        with socket.create_connection((self.host, self.port), timeout=5) as plain:
            plain.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            try:
                response = plain.recv(1024)
            except ConnectionResetError:
                response = b""
        self.assertFalse(response.startswith(b"HTTP/"))

    def test_server_sends_authenticated_tls_close(self):
        context = ssl.create_default_context(cafile=str(self.certs / "ca.pem"))
        with socket.create_connection((self.host, self.port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=DEFAULT_SERVER_NAME,
                                     suppress_ragged_eofs=False) as connection:
                connection.sendall(b"GET /health HTTP/1.1\r\nHost: sms-gateway.example.test\r\n\r\n")
                chunks = []
                while True:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break  # Strict SSL mode requires close_notify for clean EOF.
                    chunks.append(chunk)
                self.assertTrue(b"".join(chunks).startswith(b"HTTP/1.1 200"))
                connection.unwrap().close()

    def test_cli_send_and_local_recipient_read(self):
        request_file = self.root / "request.json"
        request_file.write_text(json.dumps(message()))
        result = subprocess.run([sys.executable, "-m", "test_services.sms_gateway", "send",
            "--port", str(self.port), "--ca-file", str(self.certs / "ca.pem"),
            "--api-key-file", str(self.certs / "api-key.txt"), "--request-file", str(request_file)],
            cwd=PROJECT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["http_status"], 201)
        self.assertNotIn(self.api_key, result.stdout)
        received = subprocess.run([sys.executable, "-m", "test_services.sms_gateway", "inbox",
            "--state-dir", str(self.state), "--request-id", "test-001"],
            cwd=PROJECT, capture_output=True, text=True, timeout=10)
        self.assertEqual(received.returncode, 0, received.stderr)
        self.assertEqual(json.loads(received.stdout)["messages"][0]["message"], message()["message"])

    def test_credential_generator_refuses_overwrite(self):
        before = (self.certs / "api-key.txt").read_bytes()
        with self.assertRaises(FileExistsError):
            generate(self.certs)
        self.assertEqual((self.certs / "api-key.txt").read_bytes(), before)
        for filename in ("api-key.txt", "server.key", "ca.key"):
            self.assertEqual((self.certs / filename).stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            generate(self.root / "invalid", "invalid\nDNS:injected.test")
        self.assertFalse((self.root / "invalid").exists())


if __name__ == "__main__":
    unittest.main()
