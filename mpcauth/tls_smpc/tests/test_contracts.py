from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from tls_smpc import (
    BackendCapabilities, BackendUnavailableError, ConfigurationError, ContractError,
    TLSBackend, TLSSession, SessionRequest, Target, LocalShare, PublicBytes,
    WriteRequest, WriteReceipt, ReadRequest, ReadResult, load_node, local_cluster, open_session,
)

PACKAGE = Path(__file__).resolve().parents[1]
PROFILE = "tls12-ecdhe-rsa-aes128-gcm-sha256-v1"


def request(count=3):
    return SessionRequest(local_cluster(count), "sms", "a" * 64, "b" * 64,
                          Target("127.0.0.1", 34443, "gateway.example.test", "direct_tls", PROFILE))


class ContractTests(unittest.TestCase):
    def test_session_binds_every_public_context(self):
        original = request()
        variants = [replace(original, application="email"), replace(original, task_id="c"*64),
                    replace(original, nonce="d"*64), replace(original, timeout_seconds=30),
                    replace(original, cluster=local_cluster(4)),
                    replace(original, cluster=replace(original.cluster, relay_id="node-2"))]
        for key, value in (("host", "192.0.2.1"), ("port", 465), ("server_name", "other.example.test"),
                           ("connection_mode", "smtp_starttls"), ("tls_profile", "another-profile-v1")):
            variants.append(replace(original, target=replace(original.target, **{key: value})))
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertNotEqual(original.session_id, variant.session_id)
        self.assertEqual(original.session_id, replace(original, timeout_seconds=120.0).session_id)

    def test_invalid_targets_nonce_and_timeout(self):
        original = request()
        for key, value in (("port", True), ("host", "0.0.0.0"), ("host", "https://host/path"),
                           ("server_name", "*.example.test"), ("connection_mode", "plaintext")):
            with self.subTest(key=key), self.assertRaises(ConfigurationError):
                replace(original.target, **{key: value})
        for key, value in (("nonce", "short"), ("task_id", "A"*64), ("timeout_seconds", True),
                           ("timeout_seconds", float("nan")), ("timeout_seconds", float("inf")),
                           ("timeout_seconds", 0), ("timeout_seconds", 10**1000)):
            with self.subTest(key=key, value=str(value)[:20]), self.assertRaises(ContractError):
                replace(original, **{key: value})

    def test_secret_bytes_and_node_id_do_not_enter_public_operation_digest(self):
        session = request()
        first = WriteRequest(session.session_id, "node-1", 0,
                             (PublicBytes(b"prefix:"), LocalShare("payload", b"private-share-A")))
        second = replace(first, participant_id="node-2",
                         parts=(PublicBytes(b"prefix:"), LocalShare("payload", b"private-share-B")))
        self.assertEqual(first.operation_id, second.operation_id)
        self.assertNotIn("private-share", repr(first))
        self.assertNotIn("private-share", json.dumps(first.public_descriptor()))
        self.assertNotIn("node-1", json.dumps(first.public_descriptor()))
        for variant in (replace(first, sequence=1), replace(first, session_id="c"*64),
                        replace(first, parts=(LocalShare("other", b"private-share-A"),)),
                        replace(first, parts=(PublicBytes(b"different"),))):
            self.assertNotEqual(first.operation_id, variant.operation_id)

    def test_write_rejects_wrong_node_session_duplicate_slots_and_invalid_sizes(self):
        session = request()
        message = WriteRequest(session.session_id, "node-1", 0, (LocalShare("payload", b"abc"),))
        self.assertIs(message.validate_for(session, "node-1"), message)
        for spec, node in ((session, "node-2"), (replace(session, nonce="c"*64), "node-1")):
            with self.assertRaises(ContractError):
                message.validate_for(spec, node)
        for parts in ((), [LocalShare("a", b"x")], (b"raw",),
                      (LocalShare("a", b"x"), LocalShare("a", b"y")),
                      (LocalShare("a", bytes(1024*1024)), PublicBytes(b"x"))):
            with self.subTest(parts_type=type(parts)), self.assertRaises(ContractError):
                replace(message, parts=parts)
        for data in ("text", bytearray(b"abc"), b""):
            with self.assertRaises(ContractError):
                LocalShare("a", data)
        with self.assertRaises(ContractError):
            replace(message, sequence=True)
        with self.assertRaises(ContractError):
            replace(message, sequence=-1)

    def test_results_are_bound_to_operation_and_local_node(self):
        session = request()
        outgoing = WriteRequest(session.session_id, "node-1", 0, (PublicBytes(b"abc"),))
        WriteReceipt(outgoing.operation_id, 3).validate_for(outgoing)
        for receipt in (WriteReceipt("c"*64, 3), WriteReceipt(outgoing.operation_id, 2),
                        WriteReceipt(outgoing.operation_id, True)):
            with self.assertRaises(ContractError):
                receipt.validate_for(outgoing)
        incoming = ReadRequest(session.session_id, 1, 3)
        incoming.validate_for(session)
        result = ReadResult(incoming.operation_id, "node-1", b"abc")
        self.assertIs(result.validate_for(incoming, "node-1"), result)
        self.assertNotIn("abc", repr(result))
        ReadResult(incoming.operation_id, "node-1", b"", True).validate_for(incoming, "node-1")
        for invalid in (replace(result, operation_id="c"*64), replace(result, participant_id="node-2"),
                        replace(result, share=b"abcd"), replace(result, share=b""),
                        replace(result, eof=1), replace(result, share="abc")):
            with self.assertRaises(ContractError):
                invalid.validate_for(incoming, "node-1")
        self.assertNotEqual(incoming.operation_id, replace(incoming, max_bytes=4).operation_id)
        self.assertEqual(incoming.public_descriptor()["output"], "xor-bytes/v1")


class BackendBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.request = request()
        self.local = load_node(PACKAGE / "config/node-1.example.json", self.request.cluster)

    def test_default_backend_fails_without_network_or_success(self):
        with patch("socket.create_connection") as connect:
            with self.assertRaises(BackendUnavailableError):
                open_session(self.request, self.local)
            connect.assert_not_called()

    def test_capability_mismatch_refused_before_open(self):
        capabilities = BackendCapabilities("unit-test-only", (3,), (PROFILE,), ("direct_tls",))
        variants = [replace(capabilities, party_counts=(2,)), replace(capabilities, api_version="old"),
                    replace(capabilities, tls_profiles=("other",)),
                    replace(capabilities, connection_modes=("smtp_starttls",))]
        for variant in variants:
            with self.subTest(variant=variant):
                backend = Mock(spec=TLSBackend)
                backend.capabilities.return_value = variant
                with self.assertRaises(ConfigurationError):
                    open_session(self.request, self.local, backend)
                backend.open_session.assert_not_called()

    def test_foreign_node_rejected_before_backend_probe(self):
        backend = Mock(spec=TLSBackend)
        with self.assertRaises(ConfigurationError):
            open_session(self.request, replace(self.local, participant_id="foreign"), backend)
        backend.capabilities.assert_not_called()

    def test_backend_session_binding_checked(self):
        # Only test doubles; this is NOT a TLS handshake/integration test.
        backend = Mock(spec=TLSBackend)
        backend.capabilities.return_value = BackendCapabilities(
            "unit-test-only", (3,), (PROFILE,), ("direct_tls", "smtp_starttls"))
        session = Mock(spec=TLSSession)
        session.request = self.request
        session.participant_id = "node-1"
        backend.open_session.return_value = session
        self.assertIs(open_session(self.request, self.local, backend), session)
        session.participant_id = "node-2"
        with self.assertRaises(ContractError):
            open_session(self.request, self.local, backend)
        session.abort.assert_called_once_with("session_binding_mismatch")
