"""Reference reconstruction is confined to synthetic vectors in this test file."""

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

from tls_smpc.config import local_cluster
from tls_smpc.contracts import LocalShare, SessionRequest, Target
from tls_smpc.coordination import CoordinationError
from tls_smpc.crypto_backend import NativeCryptoBackend
from tls_smpc.errors import ContractError
from tls_smpc.handshake.codec import (CERTIFICATE, SERVER_HELLO, SERVER_KEY_EXCHANGE,
    SERVER_HELLO_DONE, encode_handshake, encode_records)
from tls_smpc.handshake.policy import PROFILE, client_hello, policy_digest
from tls_smpc.handshake.state import VerifiedServerFlight
from tls_smpc.handshake import HandshakeState, ServerVerifier
from tls_smpc.key_exchange import GENERATOR, KeyExchangeResult
from tls_smpc.key_schedule import KeyScheduleRequest, KeyScheduleResult
from tls_smpc.key_schedule_backend import KeyScheduleBackend
from tls_smpc.native_backend import default_binary, write_new_json
from tls_smpc.native_transport import make_port_map
from tls_smpc.tests import test_native, test_coordination
from tls_smpc.tests.test_handshake import CLIENT_RANDOM, SERVER_RANDOM, hello_body
from tls_smpc.tests.crypto_vectors import split_test_value, xor_test_shares, reference_prf


def synthetic_request(session, participant_id="node-1", share=bytes(range(32))):
    """Public synthetic fixture, NOT a certificate-authenticated server flight."""
    transcript = client_hello(session.target.server_name, CLIENT_RANDOM) + b"".join([
        encode_handshake(SERVER_HELLO, hello_body()), encode_handshake(CERTIFICATE, b"test-only"),
        encode_handshake(SERVER_KEY_EXCHANGE, b"test-only"), encode_handshake(SERVER_HELLO_DONE, b"")])
    verified = VerifiedServerFlight(session.session_id, participant_id, CLIENT_RANDOM, SERVER_RANDOM,
        GENERATOR, hashlib.sha256(transcript).hexdigest(), "a"*64, "b"*64, policy_digest())
    context = "c"*64
    exchange = KeyExchangeResult(verified.key_exchange_request(0, context).operation_id,
                                 participant_id, GENERATOR, share)
    return KeyScheduleRequest(verified, exchange, transcript, context, "d"*64)


class KeyScheduleContractTests(unittest.TestCase):
    def setUp(self):
        self.session = SessionRequest(local_cluster(3), "key-schedule-test", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, "sms-gateway.example.test", "direct_tls", PROFILE))
        self.request = synthetic_request(self.session)

    def test_ems_includes_client_key_exchange_and_excludes_record_headers(self):
        request = self.request
        self.assertEqual(request.client_key_exchange, b"\x10\x00\x00\x42\x41" + GENERATOR)
        expected = hashlib.sha256(request.transcript + request.client_key_exchange).digest()
        self.assertEqual(request.session_hash, expected)
        self.assertNotEqual(expected, hashlib.sha256(request.transcript).digest())
        self.assertNotEqual(expected, hashlib.sha256(encode_records(request.ems_transcript)).digest())
        operation = request.master_request()
        self.assertEqual((operation.label, operation.output_bytes, operation.data.data),
                         (b"extended master secret", 48, expected))

    def test_expansion_random_order_and_gcm_layout(self):
        master, block = bytes(range(48)), bytes(range(40))
        operation = self.request.expansion_request(master)
        self.assertEqual(operation.data.data, SERVER_RANDOM + CLIENT_RANDOM)
        self.assertEqual((operation.label, operation.output_bytes), (b"key expansion", 40))
        result = KeyScheduleResult.from_shares(self.request, master, block)
        self.assertEqual(result.client_write_key.data, block[:16])
        self.assertEqual(result.server_write_key.data, block[16:32])
        self.assertEqual(result.client_write_iv.data, block[32:36])
        self.assertEqual(result.server_write_iv.data, block[36:])

    def test_binding_and_public_metadata_do_not_contain_shares(self):
        other = synthetic_request(self.session, "node-2", b"secret-share".ljust(32, b"!"))
        self.assertEqual(self.request.operation_id, other.operation_id)
        self.assertNotIn(other.exchange.premaster_share.hex(), json.dumps(other.public_descriptor()))
        self.assertNotIn("secret-share", repr(other))
        result = KeyScheduleResult.from_shares(self.request, b"m"*48, b"k"*40)
        self.assertNotIn("mmmm", repr(result))
        self.assertNotIn((b"k"*16).hex(), json.dumps(result.public_summary()))
        for change in (dict(operation_id="e"*64), dict(participant_id="node-2"),
                       dict(session_hash=b"x"*32), dict(client_write_key=LocalShare("wrong-slot", b"k"*16))):
            with self.assertRaises(ContractError):
                replace(result, **change).validate_for(self.request)

    def test_reject_stale_transcript_random_policy_and_ecdhe_binding(self):
        request = self.request
        for change in (dict(transcript=request.transcript+b"x"), dict(context_id="e"*64),
                dict(verified=replace(request.verified, server_random=b"x"*32)),
                dict(verified=replace(request.verified, policy_digest="e"*64)),
                dict(exchange=replace(request.exchange, participant_id="node-2"))):
            with self.assertRaises(ContractError):
                replace(request, **change)
        with self.assertRaises(ContractError):
            request.validate_for(replace(self.session, nonce="e"*64), "node-1")
        with self.assertRaises(ContractError):
            request.validate_for(self.session, "node-2")

    def test_bad_lengths_and_duplicate_client_key_exchange_rejected(self):
        for master, block in ((b"m"*47, b"k"*40), (b"m"*48, b"k"*39)):
            with self.assertRaises(ContractError):
                KeyScheduleResult.from_shares(self.request, master, block)
        transcript = self.request.ems_transcript
        verified = replace(self.request.verified, transcript_digest=hashlib.sha256(transcript).hexdigest())
        exchange = replace(self.request.exchange, operation_id=verified.key_exchange_request(0, "c"*64).operation_id)
        with self.assertRaises(ContractError):
            replace(self.request, transcript=transcript, verified=verified, exchange=exchange)

    @unittest.skipUnless((test_coordination.PROJECT / "build/bin/tls_smpc_crypto_circuit_test").is_file(),
                         "build native crypto circuit evaluator first")
    def test_production_prf_circuits_interoperate_with_openssl_finished(self):
        """TEST ONLY: public client scalar 1 and clear circuit evaluator.

        Completing Finished here validates the derived keys against OpenSSL; it
        does not provide a production Finished implementation or TLS session API.
        """
        import hmac
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from test_services.certificates import generate
        def evaluate(operation):
            shares = split_test_value(operation.key.data, 2)
            process = subprocess.run([str(test_coordination.PROJECT / "build/bin/tls_smpc_crypto_circuit_test")],
                input=json.dumps(dict(operation=operation.public_descriptor(), parties=2,
                                      inputs_hex=b"".join(shares).hex())),
                capture_output=True, text=True, timeout=30, check=True)
            return bytes.fromhex(json.loads(process.stdout)["test_only_plaintext_hex"])
        with tempfile.TemporaryDirectory() as temporary:
            gateway = Path(temporary) / "gateway"
            generate(gateway)
            session = replace(self.session, cluster=local_cluster(2))
            state = HandshakeState(session, "node-1", CLIENT_RANDOM, ServerVerifier.from_file(gateway / "ca.pem"))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(gateway / "server.pem", gateway / "server.key")
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            server = context.wrap_bio(incoming, outgoing, server_side=True)
            incoming.write(state.client_records())
            with self.assertRaises(ssl.SSLWantReadError):
                server.do_handshake()
            state.feed(outgoing.read())
            verified = state.verified_server()
            # d=1 => public key G and shared x coordinate equals the server's x.
            exchange = KeyExchangeResult(verified.key_exchange_request(0, "c"*64).operation_id,
                "node-1", GENERATOR, verified.server_public_key[1:33])
            request = KeyScheduleRequest(verified, exchange, state.transcript, "c"*64, "d"*64)
            master = evaluate(request.master_request())
            block = evaluate(request.expansion_request(master))
            verify_data = reference_prf(master, b"client finished", request.session_hash, 12)
            finished = encode_handshake(20, verify_data)
            explicit = bytes(8)
            aad = bytes(8) + b"\x16\x03\x03" + len(finished).to_bytes(2, "big")
            ciphertext = AESGCM(block[:16]).encrypt(block[32:36]+explicit, finished, aad)
            record = b"\x16\x03\x03" + (8+len(ciphertext)).to_bytes(2, "big") + explicit + ciphertext
            incoming.write(encode_records(request.client_key_exchange) + b"\x14\x03\x03\x00\x01\x01" + record)
            server.do_handshake()  # OpenSSL rejects incorrect EMS, ordering, keys or IVs.
            response = outgoing.read()
            self.assertEqual(response[:6], b"\x14\x03\x03\x00\x01\x01")
            encrypted = response[6:]
            self.assertEqual(encrypted[:3], b"\x16\x03\x03")
            self.assertEqual(int.from_bytes(encrypted[3:5], "big"), len(encrypted)-5)
            server_finished = AESGCM(block[16:32]).decrypt(block[36:40]+encrypted[5:13], encrypted[13:], aad)
            expected = reference_prf(master, b"server finished",
                                     hashlib.sha256(request.ems_transcript+finished).digest(), 12)
            self.assertTrue(hmac.compare_digest(server_finished, encode_handshake(20, expected)))


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real TCP/mTLS/EMP key schedule tests")
class KeyScheduleNativeTests(unittest.TestCase):
    setUp = test_native.NativeIntegrationTests.setUp
    fixture = test_native.NativeIntegrationTests.fixture

    def test_real_two_three_four_party_keys_match_independent_reference(self):
        premaster = bytes(range(32))
        for count in (2, 3, 4):
            with self.subTest(count=count):
                _, session, transport, locals_, _ = self.fixture(count=count, timeout=180)
                # Native fixture uses a different diagnostic target; select the fixed TLS profile.
                session = replace(session, target=replace(session.target, tls_profile=PROFILE, connection_mode="direct_tls"))
                shares = split_test_value(premaster, count)
                requests = [synthetic_request(session, local.participant_id, share) for local, share in zip(locals_, shares)]
                backends = [KeyScheduleBackend(NativeCryptoBackend(default_binary(count))) for _ in locals_]
                def run(i):
                    return backends[i].derive(session, locals_[i], transport, requests[i])
                try:
                    with ThreadPoolExecutor(max_workers=count) as pool:
                        results = list(pool.map(run, range(count)))
                    master = reference_prf(premaster, b"extended master secret", requests[0].session_hash, 48)
                    block = reference_prf(master, b"key expansion", SERVER_RANDOM+CLIENT_RANDOM, 40)
                    for name, expected in (("master_secret", master), ("client_write_key", block[:16]),
                            ("server_write_key", block[16:32]), ("client_write_iv", block[32:36]), ("server_write_iv", block[36:])):
                        self.assertEqual(xor_test_shares([getattr(r, name).data for r in results]), expected)
                    for local, request, result, backend in zip(locals_, requests, results, backends):
                        logs = "".join(p.read_text() for p in local.state_dir.rglob("*.json"))
                        for value in (request.exchange.premaster_share, result.master_secret.data,
                                      result.client_write_key.data, result.server_write_key.data):
                            self.assertNotIn(value.hex(), logs)
                        with self.assertRaises(ContractError):
                            backend.derive(session, local, transport, request)
                finally:
                    for backend in backends:
                        backend.cancel()


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real gateway + MASCOT + EMP tests")
class KeyScheduleCoordinationTests(unittest.TestCase):
    setUpClass = classmethod(test_coordination.CoordinationIntegrationTests.setUpClass.__func__)
    fixture = test_coordination.CoordinationIntegrationTests.fixture
    run_nodes = test_coordination.CoordinationIntegrationTests.run_nodes

    def emp_map(self, cluster):
        for _ in range(50):
            sockets = []
            try:
                transport = make_port_map(cluster, 35000+secrets.randbelow(18000))
                for channel in transport.channels():
                    sock = socket.socket(); sockets.append(sock)
                    sock.bind((channel["host"], channel["port"]))
                return transport
            except (OSError, ValueError):
                continue
            finally:
                for sock in sockets:
                    sock.close()
        self.fail("no free EMP ports")

    def derive(self, fixture, handles, transports=None):
        _, session, _, _, coordinators = fixture
        transport = self.emp_map(session.cluster)
        backends = [KeyScheduleBackend(NativeCryptoBackend(default_binary(session.cluster.party_count))) for _ in handles]
        def run(i):
            try:
                return coordinators[i].derive_keys(handles[i], backends[i], transports[i] if transports else transport)
            except Exception as exc:
                return exc
        with ThreadPoolExecutor(max_workers=len(handles)) as pool:
            results = list(pool.map(run, range(len(handles))))
        return results, backends, transport

    def test_real_gateway_and_coordinator_two_three_four_parties(self):
        for count in (2, 3, 4):
            with self.subTest(count=count):
                fixture = self.fixture(count, timeout=180, relay_last=count == 3)
                handles = self.run_nodes(fixture)
                before = [h.transcript for h in handles]
                results, backends, transport = self.derive(fixture, handles)
                self.assertTrue(all(isinstance(r, KeyScheduleResult) for r in results), results)
                self.assertEqual(len({r.operation_id for r in results}), 1)
                for i, (handle, result, backend) in enumerate(zip(handles, results, backends)):
                    self.assertEqual(handle.transcript, before[i]+handle.client_key_exchange)
                    self.assertEqual(hashlib.sha256(handle.transcript).digest(), result.session_hash)
                    self.assertIs(handle.keys, result)
                    self.assertEqual(handle.public_summary()["status"], "keys_ready")
                    self.assertFalse(handle.public_summary()["tls_session_available"])
                    self.assertIsNone(backend.crypto._process)
                    with self.assertRaises(ContractError):
                        fixture[4][i].derive_keys(handle, backend, transport)
                    handle.close()
                    with self.assertRaises(ContractError):
                        _ = handle.keys

    def test_transport_disagreement_aborts_before_sending_client_key_exchange(self):
        from tls_smpc.coordination.relay import GatewayRelay
        fixture = self.fixture(timeout=30)
        handles = self.run_nodes(fixture)
        maps = [self.emp_map(fixture[1].cluster) for _ in handles]
        with patch.object(GatewayRelay, "send", side_effect=AssertionError("must not send")) as send, \
                patch.object(KeyScheduleBackend, "derive", side_effect=AssertionError("must not compute")) as compute:
            results, _, _ = self.derive(fixture, handles, maps)
            self.assertTrue(all(isinstance(r, CoordinationError) for r in results), results)
            send.assert_not_called(); compute.assert_not_called()
        self.assertTrue(all(h.closed for h in handles))

    def test_cancellation_during_real_prf_closes_connections_and_processes(self):
        fixture = self.fixture(timeout=60)
        handles = self.run_nodes(fixture)
        entered = threading.Event()
        original = NativeCryptoBackend.compute
        def compute(backend, *args, **kwargs):
            entered.set()
            return original(backend, *args, **kwargs)
        with patch.object(NativeCryptoBackend, "compute", compute), ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.derive, fixture, handles)
            self.assertTrue(entered.wait(20))
            for coordinator in fixture[4]:
                coordinator.cancel()
            results, backends, _ = future.result(timeout=30)
        self.assertTrue(all(isinstance(r, CoordinationError) for r in results), results)
        self.assertTrue(all(h.closed for h in handles))
        self.assertTrue(all(b.crypto._process is None for b in backends))

    def test_independent_node_cli_writes_only_local_private_keys(self):
        fixture = self.fixture(timeout=180)
        root, session, _, locals_, _ = fixture
        transport = self.emp_map(session.cluster)
        write_new_json(root / "emp-transport.json", transport.to_dict())
        def run(local):
            directory = root / local.participant_id
            return subprocess.run([sys.executable, "-m", "tls_smpc.coordination",
                "--cluster", str(directory / "cluster.json"), "--session", str(directory / "session.json"),
                "--node", str(directory / "node.json"), "--transport", str(directory / "mascot-transport.json"),
                "--credentials", str(directory / "mascot-credentials"), "--spdz-home", str(self.home),
                "--emp-transport", str(root / "emp-transport.json"), "--output", str(directory / "keys.json")],
                cwd=test_coordination.PROJECT, capture_output=True, text=True, timeout=220)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, locals_))
        for local, process in zip(locals_, results):
            self.assertEqual(process.returncode, 0, process.stderr)
            path = root / local.participant_id / "keys.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            private = json.loads(path.read_text())
            self.assertEqual(private["status"], "keys_ready")
            public = json.loads(process.stdout)
            self.assertNotIn("key_shares", public)
            for name, value in private["key_shares"].items():
                self.assertEqual(len(value), 96 if name == "master_secret" else 8 if name.endswith("iv") else 32)
                self.assertNotIn(value, process.stdout+process.stderr)

    def test_one_command_key_schedule_demo(self):
        fixture = self.fixture(timeout=180)
        transport = self.emp_map(fixture[1].cluster)
        process = subprocess.run(["bash", "scripts/local_tls_smpc_coordination_demo.sh", "--parties", "2",
            "--base-port", str(fixture[1].cluster.participants[0].control_port),
            "--emp-base-port", str(transport.bases[0]), "--derive-keys", "--spdz-home", str(self.home)],
            cwd=test_coordination.PROJECT, capture_output=True, text=True, timeout=220)
        self.assertEqual(process.returncode, 0, process.stderr)
        public, _ = json.JSONDecoder().raw_decode(process.stdout)
        self.assertEqual(public["status"], "keys_ready")
        self.assertTrue(public["gateway_connection_retained"])
        self.assertFalse(public["tls_session_available"])
        self.assertNotIn("key_shares", process.stdout)
        self.assertIn("handles closed", process.stdout)
