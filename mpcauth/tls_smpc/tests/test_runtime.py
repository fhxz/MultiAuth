"""Actual multi-round EMP runtime tests; no simulated preprocessing materials."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
import secrets
import time
import unittest

from tls_smpc.contracts import LocalShare, PublicBytes
from tls_smpc.crypto import PublicEqualityRequest, BYTES_EQUAL
from tls_smpc.errors import ContractError, SessionAbortedError
from tls_smpc.preprocessing import PreparedCrypto
from tls_smpc.runtime import NativeRuntime
from tls_smpc.tests import test_native
from tls_smpc.tests.crypto_vectors import split_test_value


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION")=="1", "enable real runtime tests")
class RuntimeIntegrationTests(unittest.TestCase):
    setUp = test_native.NativeIntegrationTests.setUp
    fixture = test_native.NativeIntegrationTests.fixture

    def runtimes(self, count=3, lanes=1):
        _, session, transport, locals_, _ = self.fixture(count=count, timeout=60)
        with ThreadPoolExecutor(max_workers=count) as pool:
            futures = [pool.submit(NativeRuntime, session, p, transport, lanes) for p in locals_]
            runtimes = []
            try:
                for f in futures:
                    runtime = f.result()
                    runtimes.append(runtime)
                    self.addCleanup(runtime.close)
            except BaseException:
                for r in runtimes: r.close()
                raise
        return session, transport, locals_, runtimes

    def prepare(self, session, transport, locals_, runtimes, sequence=0, lease=60):
        ops = [PublicEqualityRequest(session.session_id,p.participant_id,sequence,BYTES_EQUAL,
            LocalShare("secret",bytes(32)),PublicBytes(b"x"*32), output_bytes=16) for p in locals_]
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            handles = list(pool.map(lambda i:runtimes[i].prepare(PreparedCrypto,session,locals_[i],transport,ops[i],lease),range(len(locals_))))
        for h in handles: self.addCleanup(h.close)
        return ops, handles

    def test_three_party_same_process_new_material_multiple_rounds(self):
        session, transport, locals_, runtimes = self.runtimes()
        pids = [r.lanes[0].process.pid for r in runtimes]
        epochs = [r.lanes[0].epoch for r in runtimes]
        self.assertEqual(len(set(epochs)),1)
        for sequence in range(3):
            ops, handles = self.prepare(session,transport,locals_,runtimes,sequence)
            shares = split_test_value(b"x"*32 if sequence!=1 else b"y"*32,3)
            actual = [replace(op,key=LocalShare("secret",s)) for op,s in zip(ops,shares)]
            with ThreadPoolExecutor(max_workers=3) as pool:
                results = list(pool.map(lambda i:handles[i].consume(actual[i]),range(3)))
            self.assertEqual([r.equal for r in results],[sequence!=1]*3)
            self.assertEqual([r.lanes[0].process.pid for r in runtimes],pids)
            for handle,op in zip(handles,actual):
                data=json.loads((handle.run/"result.json").read_text())
                self.assertTrue(data["runtime_reused"])
                self.assertEqual(data["metrics"]["emp.setup_ot.seconds"],0)
                self.assertGreater(data["metrics"]["emp.independent_triples.seconds"],0)
                self.assertEqual(data["metrics"]["emp.measured_jobs"],1)
                with self.assertRaises(ContractError):handle.consume(op)
                handle.close()  # closing an old handle must not kill the lane
            self.assertTrue(all(r.lanes[0].process.poll() is None for r in runtimes))

    def test_binding_failure_burns_lane(self):
        session,transport,locals_,runtimes=self.runtimes()
        ops,handles=self.prepare(session,transport,locals_,runtimes)
        with self.assertRaises(ContractError):handles[0].consume(replace(ops[0],sequence=1))
        with self.assertRaises(ContractError):handles[0].consume(ops[0])
        self.assertTrue(runtimes[0].lanes[0].dead)
        with self.assertRaises(ContractError):runtimes[0].prepare(PreparedCrypto,session,locals_[0],transport,replace(ops[0],sequence=1),60)

    def test_expired_job_does_not_reset_ot_stream(self):
        session,transport,locals_,runtimes=self.runtimes()
        ops,handles=self.prepare(session,transport,locals_,runtimes,lease=1)
        time.sleep(1.2)
        for handle,op,runtime in zip(handles,ops,runtimes):
            with self.assertRaises(SessionAbortedError):handle.consume(op)
            self.assertTrue(runtime.lanes[0].dead)

    def test_multiple_prepared_slots_do_not_reuse_busy_lane(self):
        session,transport,locals_,runtimes=self.runtimes(lanes=2)
        first,h1=self.prepare(session,transport,locals_,runtimes,0)
        second,h2=self.prepare(session,transport,locals_,runtimes,1)
        self.assertNotEqual(h1[0].process.pid,h2[0].process.pid)
        with self.assertRaises(ContractError):runtimes[0].prepare(PreparedCrypto,session,locals_[0],transport,replace(first[0],sequence=2),60)
        for ops,handles in ((second,h2),(first,h1)):
            shares=split_test_value(b"x"*32,3)
            with ThreadPoolExecutor(max_workers=3) as pool:
                results=list(pool.map(lambda i:handles[i].consume(replace(ops[i],key=LocalShare("secret",shares[i]))),range(3)))
            self.assertTrue(all(r.equal for r in results))

    def test_two_and_four_parties(self):
        for count in (2,4):
            with self.subTest(parties=count):
                session,transport,locals_,runtimes=self.runtimes(count=count)
                ops,handles=self.prepare(session,transport,locals_,runtimes)
                shares=split_test_value(b"x"*32,count)
                with ThreadPoolExecutor(max_workers=count) as pool:
                    results=list(pool.map(lambda i:handles[i].consume(replace(ops[i],key=LocalShare("secret",shares[i]))),range(count)))
                self.assertTrue(all(r.equal for r in results))

    def test_persistent_aead_success_then_bad_tag_burns_context(self):
        from tls_smpc.aead import AeadRequest, GCM_DECRYPT
        from tls_smpc.aead_backend import NativeAeadBackend
        from tls_smpc.prepared_aead import PreparedAead
        from tls_smpc.native_backend import default_binary
        from tls_smpc.tests.aead_vectors import GCM_VECTORS
        from tls_smpc.tests.crypto_vectors import xor_test_shares
        session,transport,locals_,runtimes=self.runtimes()
        key,nonce,plain,aad,cipher,tag=GCM_VECTORS[2]
        key_id=secrets.token_hex(32)
        for local,part in zip(locals_,split_test_value(key,3)):
            NativeAeadBackend(default_binary(3)).import_key(session.cluster,local,key_id,part)
        for sequence in (0,1):
            supplied_tag=tag if sequence==0 else bytes([tag[0]^1])+tag[1:]
            ops=[AeadRequest(session.session_id,p.participant_id,sequence,key_id,
                GCM_DECRYPT,cipher,False,nonce,aad,supplied_tag) for p in locals_]
            with ThreadPoolExecutor(max_workers=3) as pool:
                handles=list(pool.map(lambda i:runtimes[i].prepare(PreparedAead,session,locals_[i],
                    transport,ops[i].preparation_template(),60),range(3)))
            for h in handles:self.addCleanup(h.close)
            with ThreadPoolExecutor(max_workers=3) as pool:
                futures=[pool.submit(h.consume,op) for h,op in zip(handles,ops)]
                if sequence==0:
                    self.assertEqual(xor_test_shares([f.result().share for f in futures]),plain)
                else:
                    for future in futures:
                        with self.assertRaises(SessionAbortedError):future.result()
                    self.assertTrue(all(r.lanes[0].dead for r in runtimes))

    def test_cancel_interrupts_persistent_online_wait(self):
        session,transport,locals_,runtimes=self.runtimes()
        ops,handles=self.prepare(session,transport,locals_,runtimes)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(handles[0].consume,ops[0])
            deadline=time.monotonic()+5
            while not (handles[0].run/"consumed.json").exists() and time.monotonic()<deadline:
                time.sleep(0.01)
            handles[0].close()
            with self.assertRaises(SessionAbortedError):future.result(timeout=5)
        self.assertTrue(runtimes[0].lanes[0].dead)
