from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest

from tls_smpc import LocalShare, PublicBytes, ContractError, ConfigurationError, BackendUnavailableError, open_session
from tls_smpc.config import load_json
from tls_smpc.crypto import CryptoRequest, CryptoResult, HMAC_SHA256, TLS12_PRF_SHA256
from tls_smpc.crypto_backend import NativeCryptoBackend, RESULT_PREFIX, parse_crypto_result, load_operation
from tls_smpc.errors import SessionAbortedError
from tls_smpc.native_backend import default_binary, write_new_json
from tls_smpc.tests import test_native as native_tests
from tls_smpc.tests.crypto_vectors import (HMAC_VECTORS, PRF_KEY, PRF_SEED, PRF_LABEL, PRF_EXPECTED,
    split_test_value, xor_test_shares, reference_prf)

PROJECT = Path(__file__).resolve().parents[2]
EVALUATOR = PROJECT / "build/bin/tls_smpc_crypto_circuit_test"


def request(key=b"key", data=b"message", shared=False, algorithm=HMAC_SHA256, label=b"", length=32):
    return CryptoRequest("a"*64,"node-1",0,algorithm,LocalShare("key",key),
        LocalShare("data",data) if shared else PublicBytes(data),label,length)


class CryptoContractTests(unittest.TestCase):
    def test_public_binding_hides_shares_and_binds_every_parameter(self):
        op=request(shared=True)
        other=replace(op,participant_id="node-2",key=LocalShare("key",b"xxx"),data=LocalShare("data",b"yyyyyyy"))
        self.assertEqual(op.operation_id,other.operation_id)
        self.assertNotIn(op.key.data.hex(),json.dumps(op.public_descriptor()))
        self.assertNotIn(op.data.data.hex(),json.dumps(op.public_descriptor()))
        self.assertNotIn("b'key'",repr(op))
        for changed in (replace(op,sequence=1),replace(op,session_id="b"*64),replace(op,key=LocalShare("key2",b"key")),
                replace(op,key=LocalShare("key",b"keys")),replace(op,data=PublicBytes(b"message")),
                replace(op,algorithm=TLS12_PRF_SHA256),replace(op,data=LocalShare("other",b"message"))):
            self.assertNotEqual(op.operation_id,changed.operation_id)
        prf=replace(op,algorithm=TLS12_PRF_SHA256)
        self.assertNotEqual(prf.operation_id,replace(prf,label=b"x").operation_id)
        self.assertNotEqual(prf.operation_id,replace(prf,output_bytes=48).operation_id)
        public=request()
        self.assertNotEqual(public.operation_id,replace(public,data=PublicBytes(b"messagE")).operation_id)

    def test_invalid_lengths_types_algorithms_and_labels(self):
        op=request()
        for change in (dict(algorithm="sha384"),dict(key=PublicBytes(b"key")),dict(key=LocalShare("key",b"a"*257)),
            dict(data=PublicBytes(b"a"*1025)),dict(data=b"raw"),dict(sequence=True),dict(sequence=-1),
            dict(label=b"x"),dict(output_bytes=16),dict(output_bytes=True),dict(data=LocalShare("key",b"message"))):
            with self.subTest(change=list(change)),self.assertRaises((ValueError,TypeError)):
                replace(op,**change)
        for label,length in ((b"\x80",32),(b"a"*129,32),("text",32),(b"",0),(b"",129),(b"",False)):
            with self.assertRaises(ContractError):
                replace(op,algorithm=TLS12_PRF_SHA256,label=label,output_bytes=length)

    def test_result_binding_and_hidden_repr(self):
        op=request()
        result=CryptoResult(op.operation_id,op.participant_id,b"s"*32)
        self.assertIs(result.validate_for(op),result)
        self.assertNotIn("ssss",repr(result))
        for value in (replace(result,share=b"s"*31),replace(result,operation_id="b"*64),replace(result,participant_id="node-2")):
            with self.assertRaises(ContractError):value.validate_for(op)

    def test_native_output_requires_success_and_exact_private_binding(self):
        op=request()
        session=SimpleNamespace(session_id=op.session_id)
        plan=dict(protocol="tls-smpc-crypto/v1",party_count=2,circuit_digest="b"*64,
                  input_bits=48,output_bytes=32,gate_count=100,and_count=10,tls_session_available=False)
        record=dict(plan,job_id="c"*64,session_id=op.session_id,operation_id=op.operation_id,
                    participant_id=op.participant_id,status="completed",share_hex="de"*32)
        line=RESULT_PREFIX+json.dumps(record)
        self.assertEqual(parse_crypto_result(line,0,plan,session,op,"c"*64),record)
        for text,code in ((line,2),(line,124),(line+"\n"+line,0),("",0)):
            with self.assertRaises(SessionAbortedError):parse_crypto_result(text,code,plan,session,op,"c"*64)
        for patch in (dict(share_hex="de"*31),dict(share_hex="DE"*32),dict(operation_id="d"*64),
                      dict(participant_id="node-2"),dict(tls_session_available=True),dict(output_bytes=True)):
            with self.assertRaises(SessionAbortedError):
                parse_crypto_result(RESULT_PREFIX+json.dumps(dict(record,**patch)),0,plan,session,op,"c"*64)


@unittest.skipUnless(EVALUATOR.is_file(),"build tls_smpc_crypto_circuit_test first")
class CryptoCircuitTests(unittest.TestCase):
    def evaluate(self, key, data, algorithm=HMAC_SHA256, label=b"", length=32, count=2, shared=False):
        keys=split_test_value(key,count)
        values=split_test_value(data,count) if shared else [b""]*count
        op=request(keys[0],values[0] if shared else data,shared,algorithm,label,length)
        process=subprocess.run([str(EVALUATOR)],input=json.dumps(dict(operation=op.public_descriptor(),
            parties=count,inputs_hex=b"".join(k+d for k,d in zip(keys,values)).hex()))+"\n",
            capture_output=True,text=True,timeout=30)
        self.assertEqual(process.returncode,0,process.stderr)
        return bytes.fromhex(json.loads(process.stdout)["test_only_plaintext_hex"])

    def test_rfc4231_vectors_public_and_shared_messages(self):
        for i,(key,data,expected) in enumerate(HMAC_VECTORS):
            with self.subTest(vector=i):
                self.assertEqual(self.evaluate(key,data,shared=i%2==1),bytes.fromhex(expected))

    def test_sha_padding_key_hashing_and_full_byte_range(self):
        for keylen,datalen in ((1,1),(63,55),(64,56),(65,63),(131,64),(256,65),(32,119),(32,120),(32,1024)):
            with self.subTest(keylen=keylen,datalen=datalen):
                key=bytes(i%256 for i in range(keylen));data=bytes((255-i)%256 for i in range(datalen))
                self.assertEqual(self.evaluate(key,data,shared=True,count=4),hmac.digest(key,data,"sha256"))

    def test_openssl_nist_prf_vector_and_truncation(self):
        self.assertEqual(reference_prf(PRF_KEY,PRF_LABEL,PRF_SEED,48),PRF_EXPECTED)
        self.assertEqual(self.evaluate(PRF_KEY,PRF_SEED,TLS12_PRF_SHA256,PRF_LABEL,48),PRF_EXPECTED)
        for length in (1,12,31,32,33,64,128):
            with self.subTest(length=length):
                self.assertEqual(self.evaluate(b"a"*65,b"b"*56,TLS12_PRF_SHA256,b"label\x00",length,shared=True),
                    reference_prf(b"a"*65,b"label\x00",b"b"*56,length))

    def test_native_plan_rejects_invalid_descriptors_without_network(self):
        op=request().public_descriptor()
        for patch in (dict(key_bytes=0),dict(output_bytes=True),dict(data_kind="clear"),dict(data_hex="00"),
                      dict(label_hex="80"),dict(output="plaintext"),dict(sequence=-1),dict(extra=1)):
            process=subprocess.run([str(EVALUATOR)],input=json.dumps(dict(operation=dict(op,**patch),
                parties=2,inputs_hex="")),capture_output=True,text=True,timeout=5)
            self.assertNotEqual(process.returncode,0)


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION")=="1","enable real TCP/mTLS/EMP integration tests")
class CryptoIntegrationTests(unittest.TestCase):
    setUp=native_tests.NativeIntegrationTests.setUp
    fixture=native_tests.NativeIntegrationTests.fixture

    def operations(self, session, key, data, algorithm=HMAC_SHA256, label=b"", length=32, shared=False, sequence=0):
        count=session.cluster.party_count
        keys=split_test_value(key,count);values=split_test_value(data,count) if shared else [data]*count
        return [CryptoRequest(session.session_id,node.id,sequence,algorithm,LocalShare("key",keys[i]),
            LocalShare("data",values[i]) if shared else PublicBytes(data),label,length)
            for i,node in enumerate(session.cluster.participants)]

    def run_nodes(self, session, plan, locals_, operations, expect_failure=False):
        backends=[NativeCryptoBackend(default_binary(session.cluster.party_count)) for _ in locals_]
        def run(i):
            try:return backends[i].compute(session,locals_[i],plan,operations[i])
            except (ValueError,SessionAbortedError) as exc:return exc
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            futures=[pool.submit(run,i) for i in range(len(locals_))]
            results=[f.result(timeout=session.timeout_seconds+35) for f in futures]
        for backend in backends:self.assertIsNone(backend._process)
        for result in results:
            self.assertIsInstance(result,SessionAbortedError if expect_failure else CryptoResult)
        return results

    def test_real_hmac_and_prf_two_three_four_parties(self):
        for count in (2,3,4):
            root,session,plan,locals_,_=self.fixture(count=count,timeout=180)
            for algorithm in (HMAC_SHA256,TLS12_PRF_SHA256):
                with self.subTest(count=count,algorithm=algorithm):
                    if algorithm==HMAC_SHA256:
                        key,data,expected=HMAC_VECTORS[0];expected=bytes.fromhex(expected)
                        ops=self.operations(session,key,data,shared=True)
                    else:
                        expected=PRF_EXPECTED
                        ops=self.operations(session,PRF_KEY,PRF_SEED,algorithm,PRF_LABEL,48,sequence=1)
                    results=self.run_nodes(session,plan,locals_,ops)
                    self.assertEqual(xor_test_shares([r.share for r in results]),expected)
                    for local,op,result in zip(locals_,ops,results):
                        run_dir=local.state_dir/"native-crypto"/session.session_id/str(op.sequence)
                        status=load_json(run_dir/"result.json")
                        self.assertEqual(status["status"],"completed")
                        self.assertNotIn("share_hex",status)
                        text="".join(p.read_text() for p in run_dir.iterdir())
                        for secret in (op.key.data.hex(),result.share.hex()):self.assertNotIn(secret,text)
                        with self.assertRaises(ContractError):
                            NativeCryptoBackend(default_binary(count)).compute(session,local,plan,op)
                    with self.assertRaises(BackendUnavailableError):
                        open_session(session,locals_[0],NativeCryptoBackend(default_binary(count)))

    def test_operation_mismatch_and_missing_node_fail_without_output_share(self):
        for missing in (False,True):
            _,session,plan,locals_,_=self.fixture(count=2,timeout=3)
            ops=self.operations(session,b"key",b"message")
            if missing:locals_=locals_[:1];ops=ops[:1]
            else:ops[1]=replace(ops[1],data=PublicBytes(b"changed"))
            self.run_nodes(session,plan,locals_,ops,expect_failure=True)
            for local in locals_:
                status=load_json(local.state_dir/"native-crypto"/session.session_id/"0"/"result.json")
                self.assertEqual(status["status"],"aborted")
                self.assertNotIn("share_hex",status)

    def test_cancel_and_reject_wrong_binary_or_node(self):
        _,session,plan,locals_,_=self.fixture(count=2,timeout=60)
        ops=self.operations(session,b"key",b"message")
        with self.assertRaises(ConfigurationError):
            NativeCryptoBackend(default_binary(3)).compute(session,locals_[0],plan,ops[0])
        with self.assertRaises(ContractError):
            NativeCryptoBackend(default_binary(2)).compute(session,locals_[0],plan,ops[1])
        backend=NativeCryptoBackend(default_binary(2))
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending=pool.submit(backend.compute,session,locals_[0],plan,ops[0])
            deadline=time.monotonic()+10
            while backend._process is None and time.monotonic()<deadline:time.sleep(0.01)
            self.assertIsNotNone(backend._process)
            process=backend._process
            backend.cancel()
            with self.assertRaises(SessionAbortedError):pending.result(timeout=5)
        self.assertIsNotNone(process.poll())

    def test_cli_keeps_local_output_out_of_stdout_and_reuses_share(self):
        root,session,plan,locals_,_=self.fixture(count=2,timeout=120)
        ops=self.operations(session,b"key",b"message")
        write_new_json(root/"operation.json",ops[0].public_descriptor())
        processes=[]
        try:
            for node,op in zip(session.cluster.participants,ops):
                node_dir=root/node.id
                write_new_json(node_dir/"crypto-input.json",dict(key_share=op.key.data.hex(),data_share=""))
                self.assertEqual(load_operation(root/"operation.json",node_dir/"crypto-input.json",session,node.id),op)
                processes.append(subprocess.Popen([sys.executable,"-m","tls_smpc.crypto_backend",
                    "--config",str(root/"cluster.json"),"--node-config",str(node_dir/"node.json"),
                    "--session-file",str(root/"session.json"),"--transport-file",str(root/"emp-ports.json"),
                    "--operation-file",str(root/"operation.json"),"--input-file",str(node_dir/"crypto-input.json"),
                    "--output-file",str(node_dir/"derived.json")],cwd=PROJECT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True))
            for process in processes:
                stdout,stderr=process.communicate(timeout=130)
                self.assertEqual(process.returncode,0,stderr)
                self.assertNotIn("share_hex",stdout)
                self.assertEqual(json.loads(stdout)["status"],"completed")
        finally:
            for process in processes:
                if process.poll() is None:process.kill()
                process.communicate()
        shares=[]
        for node in session.cluster.participants:
            path=root/node.id/"derived.json"
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            shares.append(bytes.fromhex(load_json(path)["share_hex"]))
        derived=hmac.digest(b"key",b"message","sha256")
        self.assertEqual(xor_test_shares(shares),derived)
        next_ops=[CryptoRequest(session.session_id,node.id,1,HMAC_SHA256,LocalShare("derived",share),PublicBytes(b"next"))
                  for node,share in zip(session.cluster.participants,shares)]
        results=self.run_nodes(session,plan,locals_,next_ops)
        self.assertEqual(xor_test_shares([r.share for r in results]),hmac.digest(derived,b"next","sha256"))

    def test_long_key_and_shared_seed_short_prf(self):
        _,session,plan,locals_,_=self.fixture(count=2,timeout=120)
        key,data,expected=HMAC_VECTORS[4]
        results=self.run_nodes(session,plan,locals_,self.operations(session,key,data))
        self.assertEqual(xor_test_shares([r.share for r in results]),bytes.fromhex(expected))
        ops=self.operations(session,PRF_KEY,PRF_SEED,TLS12_PRF_SHA256,PRF_LABEL,12,shared=True,sequence=1)
        results=self.run_nodes(session,plan,locals_,ops)
        self.assertEqual(xor_test_shares([r.share for r in results]),PRF_EXPECTED[:12])

    def test_one_command_crypto_demo(self):
        _,_,plan,_,_=self.fixture(count=2)
        process=subprocess.run(["bash",str(PROJECT/"scripts/local_tls_smpc_crypto_demo.sh"),
            "--parties","2","--base-port",str(plan.bases[0])],cwd=self.root,
            capture_output=True,text=True,timeout=120)
        self.assertEqual(process.returncode,0,process.stderr)
        result=json.loads(process.stdout)
        self.assertIs(result["test_vector_verified"],True)
        self.assertIs(result["tls_session_available"],False)
        self.assertNotIn("share_hex",result)
