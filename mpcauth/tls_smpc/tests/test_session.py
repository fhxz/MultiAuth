from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_services.certificates import generate
from test_services.demo import wait_address, stop
from tls_smpc import open_session
from tls_smpc import records
from tls_smpc.config import load_node, local_cluster
from tls_smpc.contracts import LocalShare, PublicBytes, SessionRequest, Target, ReadRequest, WriteRequest
from tls_smpc.coordination.demo import prepare
from tls_smpc.crypto import CryptoRequest, SHA256_SUFFIX
from tls_smpc.errors import ContractError, SessionAbortedError
from tls_smpc.handshake import HandshakeState, ServerVerifier
from tls_smpc.handshake.policy import RECORD_PROFILE, PROFILE
from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.native_backend import default_binary, write_new_json
from tls_smpc.native_transport import make_port_map
from tls_smpc.session_backend import CollectiveTLSBackend, CollectiveTLSSession
from tls_smpc.transcript_hash import public_prefix, suffix_request
from tls_smpc.tests.crypto_vectors import split_test_value, xor_test_shares

PROJECT = Path(__file__).resolve().parents[2]


class SessionContractTests(unittest.TestCase):
    def session(self, count=2):
        return SessionRequest(local_cluster(count), "tls-test", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, "sms-gateway.example.test", "direct_tls", RECORD_PROFILE))

    def test_record_framing_limits_sequences_and_aad(self):
        self.assertEqual(records.aad(1, 23, 512), bytes(7)+b"\x01\x17\x03\x03\x02\x00")
        self.assertEqual(records.parse(records.CHANGE_CIPHER_SPEC), (20, b"\x01"))
        for wire in (b"", b"\x17\x03\x01\x00\x00", b"\x17\x03\x03\x00\x01",
                     b"\x17\x03\x03\x02\x19"+bytes(537)):
            with self.assertRaises(SessionAbortedError): records.parse(wire)
        with self.assertRaises(SessionAbortedError): records.aad(2**64, 23, 1)

    def test_mfl512_is_negotiated_with_unmodified_openssl(self):
        with tempfile.TemporaryDirectory() as directory:
            gateway = Path(directory)/"gateway"; generate(gateway)
            state = HandshakeState(self.session(), "node-1", bytes(32), ServerVerifier.from_file(gateway/"ca.pem"))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(gateway/"server.pem", gateway/"server.key")
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            server = context.wrap_bio(incoming, outgoing, server_side=True)
            incoming.write(state.client_records())
            with self.assertRaises(ssl.SSLWantReadError): server.do_handshake()
            state.feed(outgoing.read())
            self.assertEqual(state.verified_server().session_id, self.session().session_id)

    def test_secret_suffix_hash_circuit_matches_hashlib_at_block_boundaries(self):
        evaluator = PROJECT/"build/bin/tls_smpc_crypto_circuit_test"
        if not evaluator.exists(): self.skipTest("build circuit evaluator")
        for length in (0, 1, 39, 40, 55, 56, 63, 64, 65, 119, 120, 1024, 1537):
            with self.subTest(prefix_bytes=length):
                prefix = bytes(i%256 for i in range(length))
                suffix = b"\x14\0\0\x0c"+bytes(range(12))
                shares = split_test_value(suffix, 2)
                operations = [suffix_request(self.session(), "node-"+str(i+1), 3, prefix, shares[i]) for i in range(2)]
                self.assertEqual(operations[0].operation_id, operations[1].operation_id)
                process = subprocess.run([str(evaluator)], input=json.dumps(dict(operation=operations[0].public_descriptor(),
                    parties=2, inputs_hex=b"".join(op.key.data+op.data.data for op in operations).hex())),
                    text=True, capture_output=True, timeout=30)
                self.assertEqual(process.returncode, 0, process.stderr)
                self.assertEqual(json.loads(process.stdout)["test_only_plaintext_hex"], hashlib.sha256(prefix+suffix).hexdigest())

    def test_invalid_sha_prefix_and_control_output_policy(self):
        from tls_smpc.coordination.protocol import validate_body, CoordinationError
        for label in (b"0"*64+b":1", b"0"*64+b":064", b"0"*64+b":999999", b"invalid"):
            with self.assertRaises(ContractError):
                CryptoRequest("a"*64, "node-1", 3, SHA256_SUFFIX, LocalShare("dummy", b"\0"), PublicBytes(b"x"), label, 32)
        with self.assertRaises(CoordinationError):
            validate_body("tls-public-output", dict(purpose="application-data", value="00"*8))

    def test_mfl_profile_rejects_missing_or_different_negotiation(self):
        from tls_smpc.handshake.codec import parse_server_hello
        from tls_smpc.handshake import HandshakeError
        from tls_smpc.handshake.policy import validate_server_hello
        from tls_smpc.tests.test_handshake import hello_body, DEFAULT_EXTENSIONS
        for extra in ((), ((1, b"\x02"),), ((1, b""),)):
            hello = parse_server_hello(hello_body(extensions=DEFAULT_EXTENSIONS+extra))
            with self.assertRaises(HandshakeError):
                validate_server_hello(hello, RECORD_PROFILE)


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real TLS/MPC integration")
class SessionIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="tls-session-tests-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.gateway = cls.root/"gateway"; generate(cls.gateway)
        log_path = cls.root/"gateway.log"
        log = log_path.open("w"); cls.addClassCleanup(log.close)
        process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve", "--port", "0",
            "--cert-file", str(cls.gateway/"server.pem"), "--key-file", str(cls.gateway/"server.key"),
            "--api-key-file", str(cls.gateway/"api-key.txt"), "--state-dir", str(cls.root/"inbox"),
            "--handshake-timeout", "600", "--request-timeout", "600"], cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
        cls.addClassCleanup(stop, process)
        host, port = wait_address(process, log_path)
        cls.target = Target(host, port, "sms-gateway.example.test", "direct_tls", RECORD_PROFILE)

    def fixture(self, count=2):
        for _ in range(100):
            sockets = []
            try:
                cluster = local_cluster(count, 36000+secrets.randbelow(16000))
                emp = make_port_map(cluster, 35000+secrets.randbelow(18000))
                endpoints = [(p.host, port) for p in cluster.participants for port in (p.control_port,p.mpc_port)]
                endpoints += [(c["host"],c["port"]) for c in emp.channels()]
                for address in endpoints:
                    sock = socket.socket(); sockets.append(sock); sock.bind(address)
                break
            except (OSError, ValueError): continue
            finally:
                for sock in sockets: sock.close()
        else: self.fail("cannot allocate ports")
        root = self.root/secrets.token_hex(8)
        request, mascot = prepare(root, cluster, self.target, self.gateway/"ca.pem", 600)
        locals_ = [load_node(root/p.id/"node.json", cluster) for p in cluster.participants]
        backends = [CollectiveTLSBackend(default_spdz_home(), mascot, root/p.id/"mascot-credentials", emp)
                    for p in cluster.participants]
        for backend in backends: self.addCleanup(backend.cancel)
        backends[0].coordinator.backend.plan(count)
        return root, request, locals_, backends

    def test_real_two_party_handshake_http_stream_and_close(self):
        self.exercise(2, padding=600)

    def test_real_three_party_handshake_http_stream_and_close(self):
        self.exercise(3)

    def test_real_four_party_handshake_http_stream_and_close(self):
        self.exercise(4)

    def assert_aborted(self, backends, results):
        self.assertTrue(all(isinstance(r, SessionAbortedError) for r in results), results)
        for backend in backends:
            self.assertEqual(backend._session.state, "ABORTED")
            self.assertTrue(backend._session._prepared.closed)
            for primitive in (backend.crypto, backend.aead, backend.compare):
                self.assertIsNone(primitive._process)

    def failed_open(self, fixture):
        _, request, locals_, backends = fixture
        def run(i):
            try: return open_session(request, locals_[i], backends[i])
            except Exception as exc: return exc
        with ThreadPoolExecutor(max_workers=2) as pool:
            return list(pool.map(run, range(2)))

    def test_tampered_server_finished_tag_aborts_handshake(self):
        from tls_smpc.coordination.relay import GatewayRelay
        fixture = self.fixture()
        original = GatewayRelay.read_record
        def read(relay, maximum=16384):
            wire = original(relay, maximum)
            if maximum == records.MAX_CIPHERTEXT and wire[0] == records.HANDSHAKE:
                return wire[:-1]+bytes([wire[-1]^1])
            return wire
        with patch.object(GatewayRelay, "read_record", read):
            results = self.failed_open(fixture)
        self.assert_aborted(fixture[3], results)

    def test_valid_record_but_finished_mismatch_aborts_handshake(self):
        fixture = self.fixture()
        original = CollectiveTLSSession._prf
        def prf(connection, label, seed):
            share = original(connection, label, seed)
            if label == b"server finished" and connection._index == 1:
                share = bytes([share[0]^1])+share[1:]
            return share
        with patch.object(CollectiveTLSSession, "_prf", prf):
            results = self.failed_open(fixture)
        self.assert_aborted(fixture[3], results)

    def test_tampered_application_tag_never_returns_plaintext_share(self):
        from tls_smpc.coordination.relay import GatewayRelay
        _, request, locals_, backends = self.fixture()
        original = GatewayRelay.read_record
        def read(relay, maximum=16384):
            wire = original(relay, maximum)
            if wire[0] == records.APPLICATION:
                return wire[:-1]+bytes([wire[-1]^1])
            return wire
        def run(i):
            try:
                connection = open_session(request, locals_[i], backends[i])
                connection.write(WriteRequest(request.session_id, locals_[i].participant_id, 0,
                    (PublicBytes(b"GET /health HTTP/1.1\r\nHost: sms-gateway.example.test\r\nConnection: close\r\n\r\n"),)))
                return connection.read(ReadRequest(request.session_id, 1))
            except Exception as exc: return exc
        with patch.object(GatewayRelay, "read_record", read), ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, range(2)))
        self.assert_aborted(backends, results)

    def test_bare_tcp_close_is_not_authenticated_eof(self):
        _, request, locals_, backends = self.fixture()
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0)); listener.listen(1); listener.settimeout(600)
        self.addCleanup(listener.close)
        request = replace(request, target=replace(request.target, port=listener.getsockname()[1]))
        def server():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.gateway/"server.pem", self.gateway/"server.key")
            raw, _ = listener.accept()
            raw.settimeout(600)
            with context.wrap_socket(raw, server_side=True) as connection:
                connection.recv(4096)
                # Deliberately no unwrap/close_notify: emulate network truncation.
        def run(i):
            try:
                connection = open_session(request, locals_[i], backends[i])
                connection.write(WriteRequest(request.session_id, locals_[i].participant_id, 0, (PublicBytes(b"test"),)))
                return connection.read(ReadRequest(request.session_id, 1))
            except Exception as exc: return exc
        with ThreadPoolExecutor(max_workers=3) as pool:
            serving = pool.submit(server)
            futures = [pool.submit(run, i) for i in range(2)]
            results = [future.result(timeout=650) for future in futures]
            serving.result(timeout=5)
        self.assert_aborted(backends, results)

    def test_timeout_during_application_operation_cleans_resources(self):
        _, request, locals_, backends = self.fixture()
        with ThreadPoolExecutor(max_workers=2) as pool:
            connections = list(pool.map(lambda i: open_session(request, locals_[i], backends[i]), range(2)))
        original_timer = threading.Timer
        def timer(interval, function, args=None, kwargs=None):
            return original_timer(min(interval, 0.5), function, args, kwargs)
        def run(i):
            try:
                return connections[i].write(WriteRequest(request.session_id, locals_[i].participant_id, 0,
                                                        (PublicBytes(b"x"*512),)))
            except Exception as exc: return exc
        with patch("tls_smpc.session_backend.threading.Timer", timer), ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, range(2)))
        self.assert_aborted(backends, results)

    def test_independent_node_cli(self):
        root, request, locals_, backends = self.fixture()
        for node in request.cluster.participants:
            write_new_json(root/node.id/"emp-transport.json", backends[0].emp_transport.to_dict())
        def run(local):
            return subprocess.run([sys.executable, "-m", "tls_smpc.session_demo", "--node-dir",
                str(root/local.participant_id), "--spdz-home", str(default_spdz_home())],
                cwd=PROJECT, capture_output=True, text=True, timeout=700)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, locals_))
        for local, process in zip(locals_, results):
            self.assertEqual(process.returncode, 0, process.stderr)
            public = json.loads(process.stdout)
            self.assertTrue(public["tls_handshake_completed"])
            self.assertTrue(public["authenticated_eof"])
            self.assertFalse(public["application_plaintext_opened"])
            self.assertEqual(public["participant_id"], local.participant_id)

    def test_one_command_session_demo(self):
        _, request, _, backends = self.fixture()
        process = subprocess.run(["bash", "scripts/local_tls_smpc_session_demo.sh", "--parties", "2",
            "--base-port", str(request.cluster.participants[0].control_port),
            "--emp-base-port", str(backends[0].emp_transport.bases[0])],
            cwd=PROJECT, capture_output=True, text=True, timeout=700)
        self.assertEqual(process.returncode, 0, process.stderr)
        public = json.loads(process.stdout)
        self.assertEqual(public["status"], "completed")
        self.assertTrue(all(node["tls_handshake_completed"] and node["authenticated_eof"] for node in public["nodes"]))

    def exercise(self, count, padding=0):
        root, request, locals_, backends = self.fixture(count)
        # Only a PUBLIC test URL is split/reconstructed in this harness.
        path_shares = split_test_value(b"/health", count)
        def run(i):
            connection = open_session(request, locals_[i], backends[i])
            self.assertEqual(connection.state, "OPEN")
            suffix = b" HTTP/1.1\r\nHost: sms-gateway.example.test\r\nConnection: close\r\n"
            if padding: suffix += b"X-Test-Padding: "+b"x"*padding+b"\r\n"
            suffix += b"\r\n"
            write = WriteRequest(request.session_id, locals_[i].participant_id, 0,
                (PublicBytes(b"GET "), LocalShare("path", path_shares[i]), PublicBytes(suffix)))
            self.assertEqual(connection.write(write).bytes_sent, write.byte_length)
            sequence, response = 1, b""
            while True:
                result = connection.read(ReadRequest(request.session_id, sequence, 37))
                response += result.share; sequence += 1
                if result.eof: break
            connection.close(); connection.close()
            self.assertEqual(connection.state, "CLOSED")
            return response
        with ThreadPoolExecutor(max_workers=count) as pool:
            responses = list(pool.map(run, range(count)))
        plaintext = xor_test_shares(responses)
        self.assertIn(b" 200 ", plaintext)
        self.assertIn(b"mock-sms-gateway", plaintext)
        for local in locals_:
            logs = "".join(p.read_text() for p in local.state_dir.rglob("*.json"))
            self.assertNotIn("key_shares", logs)
            self.assertNotIn("/health", logs)
            import sqlite3
            with sqlite3.connect(local.state_dir/"aead-private.sqlite3") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM keys").fetchone()[0], 0)

