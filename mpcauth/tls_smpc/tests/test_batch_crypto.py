from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hmac
import json
import os
import secrets
import subprocess
import unittest

from tls_smpc.contracts import LocalShare, PublicBytes
from tls_smpc.crypto import BYTES_EQUAL, PublicEqualityRequest
from tls_smpc.crypto_backend import NativeCryptoBackend
from tls_smpc.native_backend import default_binary
from tls_smpc.preprocessing import PreparedCrypto
from tls_smpc.tests import test_native
from tls_smpc.tests.crypto_vectors import split_test_value
from tls_smpc.tests.test_crypto import EVALUATOR
from sms_auth.challenge import batch_operation, response_message
from sms_auth.tests.test_delivery import session


class BatchCircuitTests(unittest.TestCase):
    def test_batch_matches_independent_hmac_and_saves_gates(self):
        for count in (2,3,4):
            binding = session(count)
            key = secrets.token_bytes(32)
            op = batch_operation(binding, "node-1", key)
            result = subprocess.run([str(EVALUATOR)], input=json.dumps(dict(parties=count,
                operation=op.public_descriptor(), inputs_hex=b"".join(split_test_value(key, count)).hex())),
                capture_output=True, text=True, check=True)
            value = json.loads(result.stdout)
            self.assertEqual(bytes.fromhex(value["test_only_plaintext_hex"]), b"".join(
                hmac.digest(key, response_message(binding, i), "sha256") for i in range(1,count+1)))
            self.assertEqual(value["output_party"], -2)

    def test_public_output_is_restricted_to_equality(self):
        binding = session(3)
        op = PublicEqualityRequest(binding.session_id, "node-1", 0, BYTES_EQUAL,
            LocalShare("receipt", b"ok"), PublicBytes(b"ok"), output_bytes=16)
        with self.assertRaises(ValueError): replace(op, algorithm="hmac-sha256", output_bytes=32)
        for supplied, expected in ((b"ok", b"\x00"*15+b"\x01"),(b"no", bytes(16))):
            result = subprocess.run([str(EVALUATOR)], input=json.dumps(dict(parties=3,
                operation=op.public_descriptor(), inputs_hex=b"".join(split_test_value(supplied,3)).hex())),
                capture_output=True, text=True, check=True)
            value = json.loads(result.stdout)
            self.assertEqual(bytes.fromhex(value["test_only_plaintext_hex"]), expected)
            self.assertEqual(value["output_party"], 0)


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real private batch tests")
class BatchIntegrationTests(unittest.TestCase):
    setUp = test_native.NativeIntegrationTests.setUp
    fixture = test_native.NativeIntegrationTests.fixture

    def test_three_recipients_receive_only_their_own_response(self):
        _, binding, transport, locals_, _ = self.fixture(count=3, timeout=120)
        templates = [batch_operation(binding, p.participant_id, bytes(32)) for p in locals_]
        with ThreadPoolExecutor(max_workers=3) as pool:
            handles = list(pool.map(lambda i: PreparedCrypto.prepare(binding, locals_[i], transport, templates[i]), range(3)))
        try:
            key = secrets.token_bytes(32)  # sampled only after preparation
            shares = split_test_value(key,3)
            ops = [batch_operation(binding, p.participant_id, s) for p,s in zip(locals_,shares)]
            with ThreadPoolExecutor(max_workers=3) as pool:
                results = list(pool.map(lambda i: handles[i].consume(ops[i]), range(3)))
            for i,result in enumerate(results,1):
                self.assertEqual(result.value, hmac.digest(key, response_message(binding,i), "sha256"))
                self.assertEqual(len(result.value),32)
            self.assertEqual(len({r.value for r in results}),3)
        finally:
            for handle in handles: handle.close()
