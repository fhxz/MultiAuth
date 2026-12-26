from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hmac
import json
import os
import secrets
import time
import unittest

from tls_smpc.contracts import LocalShare
from tls_smpc.errors import ContractError, SessionAbortedError
from tls_smpc.preprocessing import PreparedCrypto
from tls_smpc.tests import test_native
from tls_smpc.tests.crypto_vectors import split_test_value
from tls_smpc.tests.test_private_crypto import operation


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable real preprocessing tests")
class PreparedIntegrationTests(unittest.TestCase):
    setUp = test_native.NativeIntegrationTests.setUp
    fixture = test_native.NativeIntegrationTests.fixture

    def prepare_all(self, session, transport, locals_, ops, lease=60):
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            futures = [pool.submit(PreparedCrypto.prepare, session, local, transport, op, lease)
                       for local, op in zip(locals_, ops)]
            handles, errors = [], []
            for future in futures:
                try: handles.append(future.result())
                except Exception as exc: errors.append(exc)
            if errors:
                for handle in handles: handle.close()
                raise errors[0]
            return handles

    def test_three_party_three_private_outputs_input_only_after_ready_and_one_use(self):
        _, session, transport, locals_, _ = self.fixture(count=3, timeout=120)
        groups = []
        try:
            # All three jobs finish preprocessing BEFORE any challenge key exists.
            for recipient in (1, 2, 3):
                templates = [operation(session, p.participant_id, recipient, sequence=recipient-1) for p in locals_]
                handles = self.prepare_all(session, transport, locals_, templates)
                groups.append((templates, handles))
                for handle in handles:
                    started = json.loads((handle.run/"started.json").read_text())
                    self.assertFalse(started["private_inputs_supplied"])
                    self.assertFalse((handle.run/"consumed.json").exists())
                    self.assertNotIn('"phase":"online"', (handle.run/"native.stderr").read_text())
            challenge = secrets.token_bytes(32)  # generated after ALL preparations
            shares = split_test_value(challenge, 3)
            expected = hmac.digest(challenge, b"private-output-test", "sha256")
            for recipient, (templates, handles) in enumerate(groups, 1):
                ops = [replace(op, key=LocalShare(op.key.slot, shares[i])) for i, op in enumerate(templates)]
                with ThreadPoolExecutor(max_workers=3) as pool:
                    outputs = list(pool.map(lambda i: handles[i].consume(ops[i]), range(3)))
                for i, handle in enumerate(handles):
                    self.assertEqual(outputs[i].value, expected if i+1==recipient else b"")
                    result = json.loads((handle.run/"result.json").read_text())
                    self.assertEqual(result["status"], "completed")
                    self.assertEqual(result["metrics"]["emp.measured_jobs"], 1)
                    with self.assertRaises(ContractError): handle.consume(ops[i])
                    for path in handle.run.iterdir():
                        raw = path.read_text()
                        self.assertNotIn(shares[i].hex(), raw)
                        self.assertNotIn(expected.hex(), raw)
            with self.assertRaises(FileExistsError):
                PreparedCrypto.prepare(session, locals_[0], transport, groups[0][0][0])
        finally:
            for _, handles in groups:
                for handle in handles: handle.close()

    def test_wrong_binding_burns_material_and_cancellation_closes_workers(self):
        _, session, transport, locals_, _ = self.fixture(count=3, timeout=60)
        ops = [operation(session, p.participant_id) for p in locals_]
        handles = self.prepare_all(session, transport, locals_, ops)
        try:
            with self.assertRaises(ContractError): handles[0].consume(replace(ops[0], recipient_index=2))
            with self.assertRaises(ContractError): handles[0].consume(ops[0])
        finally:
            for handle in handles: handle.close()
        self.assertTrue(all(h.process.poll() is not None for h in handles))

    def test_expired_ready_worker_is_not_reused(self):
        _, session, transport, locals_, _ = self.fixture(count=3, timeout=60)
        ops = [operation(session, p.participant_id) for p in locals_]
        handles = self.prepare_all(session, transport, locals_, ops, lease=1)
        try:
            time.sleep(1.2)
            for handle, op in zip(handles, ops):
                with self.assertRaises(SessionAbortedError): handle.consume(op)
                with self.assertRaises(ContractError): handle.consume(op)
        finally:
            for handle in handles: handle.close()

    def test_cancel_interrupts_online_wait(self):
        _, session, transport, locals_, _ = self.fixture(count=3, timeout=60)
        ops = [operation(session, p.participant_id) for p in locals_]
        handles = self.prepare_all(session, transport, locals_, ops)
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(handles[0].consume, ops[0])
                deadline = time.monotonic()+5
                while not (handles[0].run/"consumed.json").exists() and time.monotonic()<deadline:
                    time.sleep(0.01)
                handles[0].close()
                with self.assertRaises(SessionAbortedError): future.result(timeout=5)
        finally:
            for handle in handles: handle.close()

    def test_missing_participants_never_publish_ready(self):
        _, session, transport, locals_, _ = self.fixture(count=3, timeout=3)
        op = operation(session, locals_[0].participant_id)
        with self.assertRaises(SessionAbortedError):
            PreparedCrypto.prepare(session, locals_[0], transport, op)
        run = locals_[0].state_dir/"native-prepared"/session.session_id/"0"
        self.assertFalse((run/"ready.json").exists())
        self.assertTrue((run/"aborted.json").exists())
        with self.assertRaises(FileExistsError):
            PreparedCrypto.prepare(session, locals_[0], transport, op)
