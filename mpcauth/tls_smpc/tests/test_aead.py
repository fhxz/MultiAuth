from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

from tls_smpc import ContractError, BackendUnavailableError, open_session
from tls_smpc.aead import AeadRequest, AeadResult, AES128_BLOCK, GCM_ENCRYPT, GCM_DECRYPT
from tls_smpc.aead_backend import NativeAeadBackend, parse_result, RESULT_PREFIX, load_operation
from tls_smpc import aead_state
from tls_smpc.config import local_cluster, load_json
from tls_smpc.errors import SessionAbortedError
from tls_smpc.native_backend import default_binary, write_new_json
from tls_smpc.tests import test_native as native_tests
from tls_smpc.tests.crypto_vectors import split_test_value, xor_test_shares
from tls_smpc.tests.aead_vectors import AES_KEY, AES_PLAIN, AES_EXPECTED, GCM_VECTORS

PROJECT = Path(__file__).resolve().parents[2]
EVALUATOR = PROJECT / "build/bin/tls_smpc_aead_circuit_test"


def operation(mode=GCM_ENCRYPT, data=b"test", secret=True, nonce=bytes(12), aad=b"", tag=b""):
    return AeadRequest("a"*64, "node-1", 0, "b"*64, mode, data, secret, nonce, aad, tag)


class AeadContractTests(unittest.TestCase):
    def test_visibility_and_binding(self):
        op = operation()
        self.assertEqual(op.operation_id, replace(op, participant_id="node-2", data=b"xxxx").operation_id)
        self.assertNotIn("b'test'", repr(op))
        self.assertNotIn(op.data.hex(), json.dumps(op.public_descriptor()))
        for changes in (dict(sequence=1), dict(key_id="c"*64), dict(session_id="d"*64), dict(secret=False),
                        dict(data=b"tests"), dict(nonce=b"1"*12), dict(aad=b"aad")):
            self.assertNotEqual(op.operation_id, replace(op, **changes).operation_id)
        public = replace(op, secret=False)
        self.assertNotEqual(public.operation_id, replace(public, data=b"xxxx").operation_id)

    def test_invalid_types_lengths_and_modes(self):
        op = operation()
        for changes in (dict(sequence=True), dict(sequence=-1), dict(secret=1), dict(key_id="id"),
                        dict(data=bytearray(3)), dict(data=bytes(513)), dict(aad=bytes(257)), dict(nonce=bytes(8)),
                        dict(tag=bytes(16)), dict(mode="CBC"), dict(mode=GCM_DECRYPT), dict(nonce="string")):
            with self.subTest(changes=list(changes)), self.assertRaises(ValueError):
                replace(op, **changes)
        self.assertEqual(len(operation(data=b"").data), 0)
        with self.assertRaises(ContractError): operation(AES128_BLOCK, bytes(16))
        with self.assertRaises(ContractError): operation(AES128_BLOCK, bytes(15), nonce=b"")

    def test_results_cannot_mix_plaintext_shares_and_ciphertext(self):
        op = operation()
        result = AeadResult(op.operation_id, op.participant_id, op.mode, ciphertext=bytes(4), tag=bytes(16))
        result.validate_for(op)
        for changes in (dict(share=bytes(4)), dict(tag=b""), dict(ciphertext=bytes(3)), dict(participant_id="node-2")):
            with self.assertRaises(ContractError): replace(result, **changes).validate_for(op)
        decrypt = operation(GCM_DECRYPT, bytes(4), False, tag=bytes(16))
        result = AeadResult(decrypt.operation_id, decrypt.participant_id, decrypt.mode, share=bytes(4))
        result.validate_for(decrypt)
        self.assertNotIn("share=", repr(result))
        with self.assertRaises(ContractError): replace(result, ciphertext=b"").validate_for(decrypt)

    def test_native_result_requires_exact_output_policy(self):
        for op in (operation(), operation(GCM_DECRYPT, bytes(4), False, tag=bytes(16))):
            plan = dict(protocol="tls-smpc-aead/v1", mode=op.mode, tls_session_available=False)
            payload = dict(ciphertext_hex="ab"*4, tag_hex="cd"*16) if op.mode == GCM_ENCRYPT else dict(share_hex="ef"*4)
            result = dict(plan, operation_id=op.operation_id, session_id=op.session_id, participant_id=op.participant_id,
                          job_id="c"*64, status="completed", **payload)
            encoded = RESULT_PREFIX+json.dumps(result)
            self.assertEqual(parse_result(encoded, 0, plan, op, "c"*64), result)
            for text, code in ((encoded, 2), (encoded, 124), (encoded+"\n"+encoded, 0), ("", 0)):
                with self.assertRaises(SessionAbortedError): parse_result(text, code, plan, op, "c"*64)
            for patch in (dict(operation_id="e"*64), dict(extra=True), dict(tls_session_available=True),
                          {next(iter(payload)): "00"}):
                with self.assertRaises(SessionAbortedError):
                    parse_result(RESULT_PREFIX+json.dumps(dict(result, **patch)), 0, plan, op, "c"*64)


class AeadStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="aead-state-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cluster = local_cluster(2)
        self.key_id = "b"*64
        aead_state.import_key(self.root, self.cluster, "node-1", self.key_id, b"x"*16, "gcm")

    def test_key_import_is_bound_and_aliases_are_rejected(self):
        self.assertEqual(aead_state.import_key(self.root, self.cluster, "node-1", self.key_id, b"x"*16, "gcm"), self.key_id)
        for key_id, share, purpose in (("c"*64, b"x"*16, "gcm"), (self.key_id, b"y"*16, "gcm"),
                                       (self.key_id, b"x"*16, "aes-block")):
            with self.assertRaises(ContractError):
                aead_state.import_key(self.root, self.cluster, "node-1", key_id, share, purpose)
        self.assertEqual((self.root/"aead-private.sqlite3").stat().st_mode & 0o777, 0o600)

    def test_nonce_reservations_survive_reopening_and_operation_changes(self):
        aead_state.reserve_nonce(self.root, self.key_id, bytes(12), "a"*64)
        with self.assertRaises(ContractError): aead_state.reserve_nonce(self.root, self.key_id, bytes(12), "d"*64)
        aead_state.reserve_nonce(self.root, self.key_id, b"1"*12, "d"*64)
        aead_state.import_key(self.root, self.cluster, "node-1", "e"*64, b"z"*16, "gcm")
        aead_state.reserve_nonce(self.root, "e"*64, bytes(12), "f"*64)

    def test_key_cannot_cross_cluster_node_or_purpose(self):
        self.assertEqual(aead_state.load_key(self.root, self.cluster, "node-1", self.key_id, "gcm"), b"x"*16)
        for cluster, node, purpose in ((replace(self.cluster, cluster_id="other"), "node-1", "gcm"),
                                       (self.cluster, "node-2", "gcm"), (self.cluster, "node-1", "aes-block")):
            with self.assertRaises(ContractError): aead_state.load_key(self.root, cluster, node, self.key_id, purpose)

    def test_private_database_permissions_are_required(self):
        (self.root/"aead-private.sqlite3").chmod(0o644)
        with self.assertRaises(ValueError): aead_state.load_key(self.root, self.cluster, "node-1", self.key_id, "gcm")


@unittest.skipUnless(EVALUATOR.is_file(), "build tls_smpc_aead_circuit_test first")
class AeadCircuitTests(unittest.TestCase):
    def evaluate(self, key, op, count=2, reference=None):
        keys = split_test_value(key, count)
        data = split_test_value(op.data, count) if op.secret else [b""]*count
        local = replace(op, data=data[0]) if op.secret else op
        payload = dict(operation=local.public_descriptor(), parties=count,
                       inputs_hex=b"".join(k+d for k,d in zip(keys,data)).hex())
        if reference is not None:
            payload.update(reference_key_hex=key.hex(), reference_plaintext_hex=reference.hex())
        process = subprocess.run([str(EVALUATOR)], input=json.dumps(payload), capture_output=True, text=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        return json.loads(process.stdout)

    def test_aes_fips_and_openssl_random_vectors(self):
        result = self.evaluate(AES_KEY, operation(AES128_BLOCK, AES_PLAIN, nonce=b""), reference=AES_PLAIN)
        self.assertEqual(result["test_output_hex"], AES_EXPECTED.hex())
        for i in range(8):
            key, plain = (bytes(16), bytes(16)) if i == 0 else (secrets.token_bytes(16), secrets.token_bytes(16))
            result = self.evaluate(key, operation(AES128_BLOCK, plain, nonce=b"", secret=i%2==0), reference=plain)
            self.assertEqual(result["test_output_hex"], result["test_reference_hex"])

    def test_gcm_known_vectors_and_valid_decryption(self):
        for key, nonce, plain, aad, cipher, tag in GCM_VECTORS:
            result = self.evaluate(key, operation(data=plain, nonce=nonce, aad=aad), reference=plain)
            self.assertEqual(result["test_output_hex"], (cipher+tag).hex())
            self.assertEqual(result["test_output_hex"], result["test_reference_hex"])
            result = self.evaluate(key, operation(GCM_DECRYPT, cipher, False, nonce, aad, tag))
            self.assertIs(result["test_tag_valid"], True)
            self.assertEqual(result["test_output_hex"], plain.hex())

    def test_gcm_boundaries_against_openssl(self):
        for length, aad_length in ((0,16),(1,0),(15,1),(16,15),(17,16),(31,17),(32,31),(33,32),(255,255),(256,256),(512,13)):
            with self.subTest(length=length, aad_length=aad_length):
                key, plain, aad = secrets.token_bytes(16), secrets.token_bytes(length), secrets.token_bytes(aad_length)
                op = operation(data=plain, secret=length%2==0, nonce=secrets.token_bytes(12), aad=aad)
                result = self.evaluate(key, op, reference=plain)
                self.assertEqual(result["test_output_hex"], result["test_reference_hex"])

    def test_invalid_tag_gates_plaintext_to_zero_inside_circuit(self):
        key, nonce, plain, aad, cipher, tag = GCM_VECTORS[2]
        valid = operation(GCM_DECRYPT, cipher, False, nonce, aad, tag)
        for field in ("data", "tag", "aad", "nonce"):
            value = getattr(valid, field)
            bad = replace(valid, **{field: bytes([value[0]^1])+value[1:]})
            result = self.evaluate(key, bad, count=3)
            self.assertIs(result["test_tag_valid"], False)
            self.assertEqual(result["test_output_hex"], bytes(len(plain)).hex())

    def test_native_descriptor_rejection(self):
        descriptor = operation().public_descriptor()
        for patch in (dict(data_bytes=True),dict(data_bytes=513),dict(data_kind="plaintext"),dict(nonce_hex="00"),
                      dict(tag_hex="00"),dict(aad_hex="a"),dict(mode="CBC"),dict(extra=1),dict(sequence=-1)):
            process = subprocess.run([str(EVALUATOR)], input=json.dumps(dict(operation=dict(descriptor,**patch),
                parties=2,inputs_hex="")), capture_output=True,text=True,timeout=5)
            self.assertNotEqual(process.returncode,0)


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION")=="1", "enable real TCP/mTLS/EMP tests")
class AeadIntegrationTests(unittest.TestCase):
    setUp = native_tests.NativeIntegrationTests.setUp
    fixture = native_tests.NativeIntegrationTests.fixture

    def keys(self, session, locals_, key, purpose="gcm"):
        key_id = secrets.token_hex(32)
        for local, share in zip(locals_, split_test_value(key, session.cluster.party_count)):
            NativeAeadBackend(default_binary(session.cluster.party_count)).import_key(session.cluster, local, key_id, share, purpose)
        return key_id

    def operations(self, session, key_id, mode, data, secret, nonce=b"", aad=b"", tag=b"", sequence=0):
        values = split_test_value(data,session.cluster.party_count) if secret else [data]*session.cluster.party_count
        return [AeadRequest(session.session_id,node.id,sequence,key_id,mode,values[i],secret,nonce,aad,tag)
                for i,node in enumerate(session.cluster.participants)]

    def run_nodes(self, session, plan, locals_, operations, failure=False):
        backends = [NativeAeadBackend(default_binary(session.cluster.party_count)) for _ in locals_]
        def run(i):
            try:return backends[i].compute(session,locals_[i],plan,operations[i])
            except (ValueError,SessionAbortedError) as exc:return exc
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            jobs = [pool.submit(run,i) for i in range(len(locals_))]
            results = [job.result(timeout=session.timeout_seconds+35) for job in jobs]
        for backend in backends:self.assertIsNone(backend._process)
        for result in results:self.assertIsInstance(result,SessionAbortedError if failure else AeadResult)
        return results

    def test_aes_and_gcm_for_two_three_four_parties(self):
        for count in (2,3,4):
            _,session,plan,locals_,_=self.fixture(count=count,timeout=180)
            aes_key=self.keys(session,locals_,AES_KEY,"aes-block")
            ops=self.operations(session,aes_key,AES128_BLOCK,AES_PLAIN,True)
            results=self.run_nodes(session,plan,locals_,ops)
            self.assertEqual(xor_test_shares([r.share for r in results]),AES_EXPECTED)
            key,nonce,plain,aad,cipher,tag=GCM_VECTORS[1]
            gcm_key=self.keys(session,locals_,key)
            ops=self.operations(session,gcm_key,GCM_ENCRYPT,plain,True,nonce,aad,sequence=1)
            results=self.run_nodes(session,plan,locals_,ops)
            for result in results:
                self.assertEqual(result.ciphertext,cipher);self.assertEqual(result.tag,tag);self.assertIsNone(result.share)
            ops=self.operations(session,gcm_key,GCM_DECRYPT,cipher,False,nonce,aad,tag,sequence=2)
            results=self.run_nodes(session,plan,locals_,ops)
            self.assertEqual(xor_test_shares([r.share for r in results]),plain)
            for local,op,result in zip(locals_,ops,results):
                run_dir=local.state_dir/"native-aead"/session.session_id/"2"
                self.assertNotIn("share_hex",load_json(run_dir/"result.json"))
                self.assertNotIn(result.share.hex(),"".join(p.read_text() for p in run_dir.iterdir()))
                with self.assertRaises(ContractError):
                    NativeAeadBackend(default_binary(count)).compute(session,local,plan,op)
            fresh=replace(session,nonce=secrets.token_hex(32))
            retry=self.operations(fresh,gcm_key,GCM_ENCRYPT,plain,True,nonce,aad)
            for local,op in zip(locals_,retry):
                with self.assertRaises(ContractError):NativeAeadBackend(default_binary(count)).compute(fresh,local,plan,op)
            with self.assertRaises(BackendUnavailableError):open_session(session,locals_[0],NativeAeadBackend(default_binary(count)))

    def test_partial_block_aad_and_all_tampering_rejected(self):
        _,session,plan,locals_,_=self.fixture(count=2,timeout=180)
        key,nonce,plain,aad,cipher,tag=GCM_VECTORS[2]
        key_id=self.keys(session,locals_,key)
        ops=self.operations(session,key_id,GCM_ENCRYPT,plain,True,nonce,aad)
        results=self.run_nodes(session,plan,locals_,ops)
        self.assertTrue(all(r.ciphertext==cipher and r.tag==tag for r in results))
        ops=self.operations(session,key_id,GCM_DECRYPT,cipher,False,nonce,aad,tag,sequence=1)
        results=self.run_nodes(session,plan,locals_,ops)
        self.assertEqual(xor_test_shares([r.share for r in results]),plain)
        for seq,field in enumerate(("data","tag","aad","nonce"),2):
            bad=[]
            for op in ops:
                value=getattr(op,field)
                bad.append(replace(op,sequence=seq,**{field:bytes([value[0]^1])+value[1:]}))
            self.run_nodes(session,plan,locals_,bad,failure=True)
            for local in locals_:
                status=load_json(local.state_dir/"native-aead"/session.session_id/str(seq)/"result.json")
                self.assertEqual(status["status"],"aborted");self.assertNotIn("share_hex",status)

    def test_empty_message_and_nonce_consumption_after_timeout(self):
        _,session,plan,locals_,_=self.fixture(count=2,timeout=120)
        key,nonce,plain,aad,cipher,tag=GCM_VECTORS[0]
        key_id=self.keys(session,locals_,key)
        ops=self.operations(session,key_id,GCM_ENCRYPT,b"",True,nonce)
        result=self.run_nodes(session,plan,locals_,ops)
        self.assertTrue(all(r.ciphertext==b"" and r.tag==tag for r in result))
        ops=self.operations(session,key_id,GCM_DECRYPT,b"",False,nonce,tag=tag,sequence=1)
        self.assertTrue(all(r.share==b"" for r in self.run_nodes(session,plan,locals_,ops)))
        short=replace(session,timeout_seconds=2,nonce=secrets.token_hex(32))
        ops=self.operations(short,key_id,GCM_ENCRYPT,b"x",True,b"1"*12)
        self.run_nodes(short,plan,locals_[:1],ops[:1],failure=True)
        fresh=replace(session,nonce=secrets.token_hex(32))
        with self.assertRaises(ContractError):
            NativeAeadBackend(default_binary(2)).compute(fresh,locals_[0],plan,replace(ops[0],session_id=fresh.session_id))

    def test_binding_mismatch_and_active_cancel(self):
        _,session,plan,locals_,_=self.fixture(count=2,timeout=3)
        key_id=self.keys(session,locals_,AES_KEY)
        ops=self.operations(session,key_id,GCM_ENCRYPT,b"x",True,bytes(12))
        ops[1]=replace(ops[1],aad=b"different")
        self.run_nodes(session,plan,locals_,ops,failure=True)
        fresh=replace(session,nonce=secrets.token_hex(32),timeout_seconds=60)
        op=replace(ops[0],session_id=fresh.session_id,nonce=b"2"*12)
        backend=NativeAeadBackend(default_binary(2))
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(backend.compute,fresh,locals_[0],plan,op)
            deadline=time.monotonic()+10
            while backend._process is None and time.monotonic()<deadline:time.sleep(0.01)
            self.assertIsNotNone(backend._process)
            process=backend._process;backend.cancel()
            with self.assertRaises(SessionAbortedError):future.result(timeout=5)
            self.assertIsNotNone(process.poll())
        with self.assertRaises(ContractError):
            NativeAeadBackend(default_binary(2)).compute(fresh,locals_[0],plan,replace(op,sequence=1))

    def test_cli_private_output_and_invalid_tag_creates_no_file(self):
        root,session,plan,locals_,_=self.fixture(count=2,timeout=120)
        key,nonce,plain,aad,cipher,tag=GCM_VECTORS[1]
        key_id=secrets.token_hex(32)
        for node,share in zip(session.cluster.participants,split_test_value(key,2)):
            key_path=root/node.id/"key.json"
            write_new_json(key_path,dict(key_share=share.hex()))
            p=subprocess.run([sys.executable,"-m","tls_smpc.aead_backend","import-key",
                "--config",str(root/"cluster.json"),"--node-config",str(root/node.id/"node.json"),
                "--key-id",key_id,"--key-file",str(key_path)],cwd=PROJECT,capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertNotIn(share.hex(),p.stdout)
        for bad in (False,True):
            ops=self.operations(session,key_id,GCM_DECRYPT,cipher,False,nonce,aad,
                                bytes([tag[0]^1])+tag[1:] if bad else tag,sequence=int(bad))
            op_path=root/("operation-"+str(bad)+".json")
            write_new_json(op_path,ops[0].public_descriptor())
            processes=[];outputs=[]
            try:
                for node,op in zip(session.cluster.participants,ops):
                    inp=root/node.id/("in-"+str(bad)+".json")
                    out=root/node.id/("out-"+str(bad)+".json")
                    outputs.append(out);write_new_json(inp,dict(data_share=""))
                    self.assertEqual(load_operation(op_path,inp,session,node.id),op)
                    processes.append(subprocess.Popen([sys.executable,"-m","tls_smpc.aead_backend","compute",
                        "--config",str(root/"cluster.json"),"--node-config",str(root/node.id/"node.json"),
                        "--session-file",str(root/"session.json"),"--transport-file",str(root/"emp-ports.json"),
                        "--operation-file",str(op_path),"--input-file",str(inp),"--output-file",str(out)],
                        cwd=PROJECT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True))
                for process in processes:
                    stdout,stderr=process.communicate(timeout=130)
                    self.assertEqual(process.returncode,2 if bad else 0,stderr)
                    self.assertNotIn("share_hex",stdout)
                    if bad:self.assertEqual(stdout,"")
            finally:
                for process in processes:
                    if process.poll() is None:process.kill()
                    process.communicate()
            if bad:
                for path in outputs:self.assertFalse(path.exists())
            else:
                for path in outputs:self.assertEqual(path.stat().st_mode&0o777,0o600)
                self.assertEqual(xor_test_shares([bytes.fromhex(load_json(p)["share_hex"]) for p in outputs]),plain)

    def test_one_command_aead_demo(self):
        _,_,plan,_,_=self.fixture(count=2)
        process=subprocess.run(["bash",str(PROJECT/"scripts/local_tls_smpc_aead_demo.sh"),
            "--parties","2","--mode","gcm","--base-port",str(plan.bases[0])],cwd=self.root,
            capture_output=True,text=True,timeout=180)
        self.assertEqual(process.returncode,0,process.stderr)
        result=json.loads(process.stdout)
        self.assertIs(result["test_vector_verified"],True)
        self.assertIs(result["tls_session_available"],False)
        self.assertNotIn("share_hex",result)
