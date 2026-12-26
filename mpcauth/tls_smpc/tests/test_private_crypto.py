from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hmac
import json
import os
import unittest

from tls_smpc.contracts import LocalShare, PublicBytes, SessionRequest, Target
from tls_smpc.config import local_cluster, load_json
from tls_smpc.crypto import CryptoRequest, PrivateCryptoRequest, PrivateCryptoResult, HMAC_SHA256
from tls_smpc.crypto_backend import NativeCryptoBackend, parse_crypto_result, RESULT_PREFIX
from tls_smpc.native_backend import default_binary
from tls_smpc.errors import SessionAbortedError
from tls_smpc.tests.crypto_vectors import split_test_value, xor_test_shares
from tls_smpc.tests import test_native


def operation(session, participant="node-1", index=1, key=bytes(32), sequence=0):
    return PrivateCryptoRequest(session.session_id, participant, sequence, HMAC_SHA256,
        LocalShare("challenge", key), PublicBytes(b"private-output-test"), recipient_index=index)


class PrivateContractTests(unittest.TestCase):
    def setUp(self):
        self.session = SessionRequest(local_cluster(2), "private-test", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, "gateway.example.test", "direct_tls", "reserved-v1"))

    def test_recipient_binding_and_no_public_output_policy(self):
        first = operation(self.session)
        second = replace(first, recipient_index=2)
        self.assertNotEqual(first.operation_id, second.operation_id)
        self.assertEqual(first.operation_id, replace(first, participant_id="node-2", key=LocalShare("challenge", b"x"*32)).operation_id)
        for index in (0, -1, True, 65):
            with self.assertRaises(ValueError): replace(first, recipient_index=index)
        with self.assertRaises(ValueError): replace(first, recipient_index=3).validate_for(self.session, "node-1")
        backend = NativeCryptoBackend(default_binary(2))
        self.assertNotEqual(backend.plan(first)["circuit_digest"], backend.plan(second)["circuit_digest"])
        shared = CryptoRequest(first.session_id, first.participant_id, first.sequence, first.algorithm, first.key, first.data)
        self.assertNotEqual(backend.plan(first)["circuit_digest"], backend.plan(shared)["circuit_digest"])
        with self.assertRaises(ValueError): backend.plan(replace(first, recipient_index=3))

    def test_non_recipient_cannot_receive_plaintext_and_result_is_hidden(self):
        for index in (1, 2):
            op = operation(self.session, index=index)
            expected = b"r"*32 if index == 1 else b""
            result = PrivateCryptoResult(op.operation_id, "node-1", index, expected)
            result.validate_for(op, self.session)
            self.assertNotIn("rrrr", repr(result))
            with self.assertRaises(ValueError): replace(result, value=b"" if expected else b"r"*32).validate_for(op, self.session)
            plan = NativeCryptoBackend(default_binary(2)).plan(op)
            record = dict(plan, job_id="c"*64, session_id=self.session.session_id, operation_id=op.operation_id,
                participant_id="node-1", status="completed", private_hex=expected.hex())
            self.assertEqual(parse_crypto_result(RESULT_PREFIX+json.dumps(record), 0, plan, self.session, op, "c"*64), record)
            record["private_hex"] = "" if expected else "ab"*32
            with self.assertRaises(SessionAbortedError):
                parse_crypto_result(RESULT_PREFIX+json.dumps(record), 0, plan, self.session, op, "c"*64)


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real private-output MPC tests")
class PrivateIntegrationTests(unittest.TestCase):
    setUp = test_native.NativeIntegrationTests.setUp
    fixture = test_native.NativeIntegrationTests.fixture

    def test_all_recipients_two_three_four_parties_and_shared_output_regression(self):
        for count in (2, 3, 4):
            root, session, transport, locals_, _ = self.fixture(count=count, timeout=120)
            key = bytes(range(32))  # synthetic known test vector, never a real challenge
            shares = split_test_value(key, count)
            backends = [NativeCryptoBackend(default_binary(count)) for _ in locals_]
            try:
                for recipient in range(1, count+1):
                    ops = [operation(session, p.participant_id, recipient, shares[i], recipient-1) for i, p in enumerate(locals_)]
                    with ThreadPoolExecutor(max_workers=count) as pool:
                        results = list(pool.map(lambda i: backends[i].compute(session, locals_[i], transport, ops[i]), range(count)))
                    for i, result in enumerate(results):
                        expected = hmac.digest(key, b"private-output-test", "sha256") if i+1 == recipient else b""
                        self.assertEqual(result.value, expected)
                        run = locals_[i].state_dir/"native-crypto"/session.session_id/str(recipient-1)
                        status = load_json(run/"result.json")
                        self.assertNotIn("private_hex", status)
                        self.assertNotIn("share_hex", status)
                        for path in run.iterdir():
                            contents = path.read_text()
                            self.assertNotIn(shares[i].hex(), contents)
                            self.assertNotIn(hmac.digest(key, b"private-output-test", "sha256").hex(), contents)
                ops = [CryptoRequest(session.session_id, p.participant_id, count, HMAC_SHA256,
                    LocalShare("key", shares[i]), PublicBytes(b"shared-regression")) for i, p in enumerate(locals_)]
                with ThreadPoolExecutor(max_workers=count) as pool:
                    results = list(pool.map(lambda i: backends[i].compute(session, locals_[i], transport, ops[i]), range(count)))
                self.assertEqual(xor_test_shares([r.share for r in results]), hmac.digest(key, b"shared-regression", "sha256"))
            finally:
                for backend in backends: backend.cancel()
