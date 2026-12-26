from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from tls_smpc.config import load_node, local_cluster
from tls_smpc.contracts import SessionRequest, Target
from tls_smpc.coordination import Coordinator, CoordinationError, PreparedHandshake
from tls_smpc.coordination.coordinator import NodeLease
from tls_smpc.coordination.demo import prepare
from tls_smpc.coordination.protocol import Channel, Deadline, MAX_FRAME, PROTOCOL, contribution_commitment
from tls_smpc.coordination.transport import ControlMesh
from tls_smpc.errors import ContractError
from tls_smpc.handshake import HandshakeState
from tls_smpc.handshake.codec import HandshakeDecoder, SERVER_HELLO, encode_handshake, encode_record, parse_server_hello, vector
from tls_smpc.handshake.policy import PROFILE
from tls_smpc.key_exchange_backend import MASCOTKeyExchangeBackend
from tls_smpc.key_exchange_demo import default_spdz_home
from tls_smpc.native_backend import canonical_json

PROJECT = Path(__file__).resolve().parents[2]


class CoordinationContractTests(unittest.TestCase):
    def setUp(self):
        self.session = SessionRequest(local_cluster(3), "coordination", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, "sms-gateway.example.test", "direct_tls", PROFILE))

    def channels(self):
        return Channel(self.session, "node-1", "node-2"), Channel(self.session, "node-2", "node-1")

    def test_roundtrip_sequences_and_replay_rejected(self):
        sender, receiver = self.channels()
        first = sender.encode("hello", {"protocol": PROTOCOL})
        self.assertEqual(int.from_bytes(first[:4], "big"), len(first)-4)
        self.assertEqual(receiver.decode(first[4:], {"hello"}), ("hello", {"protocol": PROTOCOL}))
        with self.assertRaises(CoordinationError):
            receiver.decode(first[4:], {"hello"})
        second = sender.encode("agree", {"stage": "configuration", "digest": "c"*64})
        self.assertEqual(receiver.decode(second[4:], {"agree"})[1]["digest"], "c"*64)

    def test_frame_bindings_unknown_fields_and_bad_json(self):
        sender, _ = self.channels()
        raw = sender.encode("hello", {"protocol": PROTOCOL})[4:]
        value = json.loads(raw)
        for changes in (dict(session_id="f"*64), dict(cluster_digest="f"*64), dict(sequence=True),
                        dict(sequence=1), dict(sender="node-3"), dict(recipient="node-3"),
                        dict(protocol="other"), dict(extra="secret"), dict(kind="finished")):
            with self.subTest(changes=changes), self.assertRaises(CoordinationError):
                self.channels()[1].decode(canonical_json(dict(value, **changes)).encode(), {"hello"})
        for malformed in (raw[:-1], b"[]", b"NaN", b"x"*(MAX_FRAME+1),
                           raw[:-1]+b',"sequence":0}', b"["*10000+b"]"*10000):
            with self.assertRaises(CoordinationError):
                self.channels()[1].decode(malformed, {"hello"})

    def test_only_public_message_schemas_are_accepted(self):
        sender, _ = self.channels()
        for kind, body in (("share", {"value": "a"*64}), ("reveal", {"value": "aa"}),
                           ("agree", {"stage": "unknown", "digest": "a"*64}),
                           ("hello", {"protocol": PROTOCOL, "premaster_share": "a"*64}),
                           ("server-record", {"number": True, "data": "00"*6}),
                           ("flight-end", {"records": -1, "digest": "a"*64})):
            with self.assertRaises(CoordinationError):
                sender.encode(kind, body)

    def test_random_commitment_binds_node_and_session(self):
        first = contribution_commitment(self.session.session_id, "node-1", "0"*64)
        self.assertNotEqual(first, contribution_commitment(self.session.session_id, "node-2", "0"*64))
        self.assertNotEqual(first, contribution_commitment("f"*64, "node-1", "0"*64))
        deadline = Deadline(5)
        deadline.cancelled.set()
        with self.assertRaises(CoordinationError):
            deadline.remaining()

    def test_node_lease_is_exclusive_and_consumption_survives_close(self):
        with tempfile.TemporaryDirectory() as temporary:
            local = load_node(PROJECT / "tls_smpc/config/node-1.example.json", self.session.cluster)
            local = replace(local, state_dir=Path(temporary))
            lease = NodeLease(self.session, local)
            with self.assertRaises(ContractError):
                NodeLease(replace(self.session, nonce="c"*64), local)
            lease.release()
            with self.assertRaises(ContractError):
                NodeLease(self.session, local)
            other = NodeLease(replace(self.session, nonce="c"*64), local)
            other.release()


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real TCP/mTLS/MASCOT coordination tests")
class CoordinationIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_services.certificates import generate
        from test_services.demo import wait_address, stop
        cls.temp = tempfile.TemporaryDirectory(prefix="tls-coordination-tests-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.gateway = cls.root / "gateway"
        generate(cls.gateway)
        cls.log_path = cls.root / "gateway.log"
        cls.log = cls.log_path.open("w")
        cls.addClassCleanup(cls.log.close)
        cls.process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve",
            "--port", "0", "--cert-file", str(cls.gateway / "server.pem"),
            "--key-file", str(cls.gateway / "server.key"), "--api-key-file", str(cls.gateway / "api-key.txt"),
            "--state-dir", str(cls.root / "gateway-state"), "--handshake-timeout", "210"],
            cwd=PROJECT, stdout=cls.log, stderr=subprocess.STDOUT)
        cls.addClassCleanup(stop, cls.process)
        host, port = wait_address(cls.process, cls.log_path)
        cls.target = Target(host, port, "sms-gateway.example.test", "direct_tls", PROFILE)
        cls.home = default_spdz_home()

    def fixture(self, count=2, timeout=180, relay_last=False):
        for _ in range(100):
            cluster = local_cluster(count, 36000+secrets.randbelow(18000))
            sockets = []
            try:
                for p in cluster.participants:
                    for port in (p.control_port, p.mpc_port):
                        sock = socket.socket(); sockets.append(sock)
                        sock.bind((p.host, port))
                break
            except OSError:
                continue
            finally:
                for sock in sockets: sock.close()
        else:
            self.fail("cannot allocate local test ports")
        if relay_last:
            cluster = replace(cluster, relay_id=cluster.participants[-1].id)
        root = self.root / secrets.token_hex(8)
        session, transport = prepare(root, cluster, self.target, self.gateway / "ca.pem", timeout)
        locals_ = [load_node(root / p.id / "node.json", cluster) for p in cluster.participants]
        coordinators = [Coordinator(MASCOTKeyExchangeBackend(self.home)) for _ in locals_]
        for coordinator in coordinators:
            self.addCleanup(coordinator.cancel)
        coordinators[0].backend.plan(count)
        return root, session, transport, locals_, coordinators

    def run_nodes(self, fixture, sessions=None):
        root, session, transport, locals_, coordinators = fixture
        def run(i):
            try:
                return coordinators[i].prepare(sessions[i] if sessions else session, locals_[i], transport,
                                              root / locals_[i].participant_id / "mascot-credentials")
            except Exception as exc:
                return exc
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            return list(pool.map(run, range(len(locals_))))

    def assert_all_abort(self, results, fixture):
        self.assertTrue(all(isinstance(r, CoordinationError) for r in results), results)
        for coordinator in fixture[4]:
            self.assertIsNone(coordinator.backend._process)
        for local in fixture[3]:
            statuses = list(local.state_dir.glob("coordination/sessions/*/result.json"))
            self.assertTrue(statuses)
            self.assertTrue(all(json.loads(path.read_text())["status"] == "aborted" for path in statuses))

    def test_real_two_three_four_party_preparation_and_retained_socket(self):
        for count in (2, 3, 4):
            with self.subTest(count=count):
                fixture = self.fixture(count, relay_last=count == 3)
                results = self.run_nodes(fixture)
                self.assertTrue(all(isinstance(r, PreparedHandshake) for r in results), results)
                self.assertEqual(len({r.preparation_digest for r in results}), 1)
                self.assertEqual(len({r.key_exchange.client_public_key for r in results}), 1)
                owners = [r for r in results if r.relay is not None]
                self.assertEqual(len(owners), 1)
                self.assertEqual(owners[0].verified.participant_id, fixture[1].cluster.relay_id)
                owners[0].relay.assert_waiting_for_client()
                self.assertFalse(any(r.public_summary()["tls_session_available"] for r in results))
                for result, local in zip(results, fixture[3]):
                    self.assertEqual(len(result.key_exchange.premaster_share), 32)
                    public_logs = "".join(p.read_text() for p in local.state_dir.rglob("*.json"))
                    self.assertNotIn(result.key_exchange.premaster_share.hex(), public_logs)
                    self.assertNotIn("premaster_share", public_logs)
                    result.close(); result.close()
                    self.assertTrue(result.closed)
                    with self.assertRaises(ContractError):
                        NodeLease(fixture[1], local)
                self.assertFalse(owners[0].relay.is_open)

    def test_target_mismatch_aborts_before_ecdhe(self):
        fixture = self.fixture(timeout=5)
        session = fixture[1]
        other = replace(session, target=replace(session.target, port=session.target.port+1))
        with patch.object(MASCOTKeyExchangeBackend, "exchange", side_effect=AssertionError("must not start")) as exchange:
            self.assert_all_abort(self.run_nodes(fixture, [session, other]), fixture)
            exchange.assert_not_called()

    def test_valid_but_equivocated_transcripts_are_detected_by_all_to_all_agreement(self):
        fixture = self.fixture(3, timeout=10)
        original_send = ControlMesh.send
        altered_hash = hashlib.sha256()
        verified = {}
        original_verify = HandshakeState.verified_server
        def observe(state):
            result = original_verify(state)
            verified[state.participant_id] = result.agreement_digest
            return result
        def send(mesh, peer, kind, body):
            if mesh.local.participant_id == fixture[1].cluster.relay_id and peer == "node-2":
                if kind == "server-record":
                    raw = bytes.fromhex(body["data"])
                    # Alter only unsigned ServerHello session_id, preserving both randoms
                    # and the valid SKE signature. This peer still verifies the server.
                    if body["number"] == 0:
                        messages = HandshakeDecoder().feed(raw[5:])
                        self.assertEqual(messages[0].kind, SERVER_HELLO)
                        hello = parse_server_hello(messages[0].body)
                        extensions = b"".join(k.to_bytes(2, "big")+vector(v, 2) for k,v in hello.extensions)
                        changed = (hello.version+hello.random+vector(b"equivocated", 1)
                            +hello.cipher_suite.to_bytes(2, "big")+bytes([hello.compression])+vector(extensions, 2))
                        raw = encode_record(encode_handshake(SERVER_HELLO, changed)+raw[5+len(messages[0].raw):])
                    altered_hash.update(raw)
                    body = dict(body, data=raw.hex())
                elif kind == "flight-end":
                    body = dict(body, digest=altered_hash.hexdigest())
            return original_send(mesh, peer, kind, body)
        with patch.object(ControlMesh, "send", send), patch.object(HandshakeState, "verified_server", observe), \
                patch.object(MASCOTKeyExchangeBackend, "exchange", side_effect=AssertionError("must not start")) as exchange:
            self.assert_all_abort(self.run_nodes(fixture), fixture)
            self.assertEqual(len(verified), 3)
            self.assertEqual(len(set(verified.values())), 2)
            exchange.assert_not_called()

    def test_replayed_control_frame_aborts_before_ecdhe(self):
        fixture = self.fixture(timeout=5)
        original = Channel.encode
        def replay(channel, kind, body):
            frame = original(channel, kind, body)
            return frame+frame if kind == "server-record" and body["number"] == 0 else frame
        with patch.object(Channel, "encode", replay), \
                patch.object(MASCOTKeyExchangeBackend, "exchange", side_effect=AssertionError("must not start")) as exchange:
            self.assert_all_abort(self.run_nodes(fixture), fixture)
            exchange.assert_not_called()

    def test_wrong_peer_ca_aborts_before_ecdhe(self):
        fixture = self.fixture(timeout=5)
        fixture[3][0].peer_ca_file.write_bytes((self.gateway / "ca.pem").read_bytes())
        with patch.object(MASCOTKeyExchangeBackend, "exchange", side_effect=AssertionError("must not start")) as exchange:
            self.assert_all_abort(self.run_nodes(fixture), fixture)
            exchange.assert_not_called()

    def test_missing_node_timeout_then_fresh_session_recovers(self):
        root, session, transport, locals_, coordinators = self.fixture(timeout=0.6)
        with self.assertRaises(CoordinationError):
            coordinators[0].prepare(session, locals_[0], transport, root / "node-1/mascot-credentials")
        self.assertIsNone(coordinators[0].backend._process)
        with self.assertRaises(ContractError):
            NodeLease(session, locals_[0])
        # A fresh session can acquire the lease after the failed attempt.
        lease = NodeLease(replace(session, nonce="f"*64), locals_[0]); lease.release()

    def test_active_cancel_cleans_connections(self):
        root, session, transport, locals_, coordinators = self.fixture(timeout=20)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(coordinators[0].prepare, session, locals_[0], transport,
                                 root / "node-1/mascot-credentials")
            limit = time.monotonic()+5
            while coordinators[0]._mesh is None and not future.done() and time.monotonic() < limit:
                time.sleep(0.01)
            coordinators[0].cancel()
            with self.assertRaises(CoordinationError):
                future.result(timeout=3)
        self.assertTrue(coordinators[0]._mesh.sockets.closed)

    def test_independent_node_cli_outputs_only_local_share_to_private_file(self):
        fixture = self.fixture()
        root, session, transport, locals_, _ = fixture
        def launch(i):
            node = root / locals_[i].participant_id
            return subprocess.run([sys.executable, "-m", "tls_smpc.coordination",
                "--cluster", str(node / "cluster.json"), "--session", str(node / "session.json"),
                "--node", str(node / "node.json"), "--transport", str(node / "mascot-transport.json"),
                "--credentials", str(node / "mascot-credentials"), "--spdz-home", str(self.home),
                "--output", str(node / "local-result.json")], capture_output=True, text=True, timeout=200)
        with ThreadPoolExecutor(max_workers=2) as pool:
            processes = list(pool.map(launch, range(2)))
        for i, process in enumerate(processes):
            self.assertEqual(process.returncode, 0, process.stderr)
            output = root / locals_[i].participant_id / "local-result.json"
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            result = json.loads(output.read_text())
            self.assertEqual(result["status"], "ecdhe_ready")
            self.assertNotIn(result["premaster_share"], process.stdout+process.stderr)

    def test_cancel_during_real_mpc_cleans_child_processes(self):
        fixture = self.fixture(timeout=8)
        root, session, transport, locals_, coordinators = fixture
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.run_nodes, fixture)
            deadline = time.monotonic()+6
            while coordinators[0].backend._process is None and not future.done() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIsNotNone(coordinators[0].backend._process, "did not reach real MASCOT computation")
            coordinators[0].cancel()
            results = future.result(timeout=12)
        self.assert_all_abort(results, fixture)

    def test_one_command_demo_retains_then_closes_gateway_connection(self):
        fixture = self.fixture()
        port = fixture[1].cluster.participants[0].control_port
        result = subprocess.run(["bash", "scripts/local_tls_smpc_coordination_demo.sh", "--parties", "2",
            "--base-port", str(port), "--timeout", "120", "--spdz-home", str(self.home)],
            cwd=PROJECT, capture_output=True, text=True, timeout=160)
        self.assertEqual(result.returncode, 0, result.stderr)
        public, _ = json.JSONDecoder().raw_decode(result.stdout)
        self.assertEqual(public["status"], "ecdhe_ready")
        self.assertTrue(public["gateway_connection_retained"])
        self.assertFalse(public["tls_session_available"])
        self.assertNotIn("premaster_share", result.stdout)
        self.assertIn("handles closed", result.stdout)


if __name__ == "__main__":
    unittest.main()
