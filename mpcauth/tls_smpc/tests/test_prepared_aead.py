from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
import secrets
import unittest

from tls_smpc.aead import AeadRequest, GCM_ENCRYPT, GCM_DECRYPT
from tls_smpc.aead_backend import NativeAeadBackend
from tls_smpc.errors import SessionAbortedError
from tls_smpc.native_backend import default_binary
from tls_smpc.prepared_aead import PreparedAead
from tls_smpc.tests import test_native
from tls_smpc.tests.aead_vectors import GCM_VECTORS
from tls_smpc.tests.crypto_vectors import split_test_value, xor_test_shares
from tls_smpc.tests.test_aead import operation


class DynamicAeadCircuitTests(unittest.TestCase):
    def test_public_values_do_not_change_prepared_circuit_but_change_operation(self):
        backend = NativeAeadBackend(default_binary(3))
        op = replace(operation(GCM_DECRYPT, bytes(31), False, tag=bytes(16)), online_public=True)
        different = replace(op, data=secrets.token_bytes(31), nonce=secrets.token_bytes(12), tag=secrets.token_bytes(16))
        self.assertEqual(backend.plan(op), backend.plan(different))
        self.assertNotEqual(op.operation_id, different.operation_id)
        self.assertEqual(op.preparation_template(), different.preparation_template())
        self.assertNotEqual(backend.plan(op)["circuit_digest"],
                            backend.plan(replace(op, data=bytes(32)))["circuit_digest"])


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real preprocessing tests")
class PreparedAeadIntegrationTests(unittest.TestCase):
    setUp = test_native.NativeIntegrationTests.setUp
    fixture = test_native.NativeIntegrationTests.fixture

    def run_prepared(self, count, decrypt=False, disagreement=False):
        _, session, transport, locals_, _ = self.fixture(count=count, timeout=120)
        key, nonce, plain, aad, cipher, tag = GCM_VECTORS[2]
        key_id = secrets.token_hex(32)
        shares = split_test_value(key, count)
        for local, share in zip(locals_, shares):
            NativeAeadBackend(default_binary(count)).import_key(session.cluster, local, key_id, share)
        actual = [AeadRequest(session.session_id, local.participant_id, 0, key_id,
            GCM_DECRYPT if decrypt else GCM_ENCRYPT, cipher if decrypt else part, not decrypt,
            nonce, aad, tag if decrypt else b"") for local, part in zip(locals_, split_test_value(plain, count))]
        with ThreadPoolExecutor(max_workers=count) as pool:
            handles = list(pool.map(lambda i: PreparedAead.prepare(session, locals_[i], transport,
                actual[i].preparation_template()), range(count)))
        try:
            for handle in handles:
                self.assertNotIn('"phase":"online"', (handle.run/"native.stderr").read_text())
            if disagreement:
                actual[-1] = replace(actual[-1], nonce=bytes(12))
            with ThreadPoolExecutor(max_workers=count) as pool:
                futures = [pool.submit(h.consume, op) for h, op in zip(handles, actual)]
                if disagreement:
                    for future in futures:
                        with self.assertRaises(SessionAbortedError): future.result()
                else:
                    outputs = [future.result() for future in futures]
                    if decrypt:
                        self.assertEqual(xor_test_shares([r.share for r in outputs]), plain)
                    else:
                        self.assertTrue(all(r.ciphertext == cipher and r.tag == tag for r in outputs))
                    for handle, op in zip(handles, actual):
                        with self.assertRaises(ValueError): handle.consume(op)
        finally:
            for handle in handles: handle.close()

    def test_three_party_late_nonce_aad_plaintext(self): self.run_prepared(3)
    def test_two_party_late_ciphertext_and_tag(self): self.run_prepared(2, decrypt=True)
    def test_three_party_disagreed_public_input_aborts(self): self.run_prepared(3, disagreement=True)
