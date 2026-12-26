import hashlib
import hmac
import json
from pathlib import Path
import secrets
import subprocess
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

from tls_smpc.crypto import CryptoRequest
from tls_smpc.contracts import LocalShare
from tls_smpc.paper.ec import multiply, public_sum, fresh_scalar
from tls_smpc.paper.primitives import hkdf_expand as expand, xor, ghash_share
from tls_smpc.tests.crypto_vectors import split_test_value

EVALUATOR=Path(__file__).resolve().parents[2]/'build/bin/tls_smpc_crypto_circuit_test'

def evaluate(algorithm,key,data,size,count=3):
    keys,inputs=split_test_value(key,count),split_test_value(data,count)
    op=CryptoRequest('a'*64,'node-1',0,algorithm,LocalShare('key',keys[0]),LocalShare('data',inputs[0]),output_bytes=size)
    run=subprocess.run([str(EVALUATOR)],input=json.dumps(dict(operation=op.public_descriptor(),parties=count,
        inputs_hex=b''.join(k+d for k,d in zip(keys,inputs)).hex())),text=True,capture_output=True,timeout=60)
    if run.returncode:raise AssertionError(run.stderr)
    return bytes.fromhex(json.loads(run.stdout)['test_only_plaintext_hex'])

class PaperPrimitivesTests(unittest.TestCase):
    def test_local_ec_and_public_sum_match_openssl(self):
        scalars=[fresh_scalar() for _ in range(5)]
        from tls_smpc.key_exchange import ORDER
        self.assertEqual(public_sum([multiply(s) for s in scalars]),multiply(sum(scalars)%ORDER))
        s,b=scalars[:2]
        reference=ec.derive_private_key(s,ec.SECP256R1()).exchange(ec.ECDH(),ec.derive_private_key(b,ec.SECP256R1()).public_key())
        self.assertEqual(multiply(s,multiply(b))[1:33],reference)

    def test_tls13_kdf_matches_hmac_reference(self):
        z,transcript=secrets.token_bytes(32),hashlib.sha256(b'hello transcript').digest()
        empty=hashlib.sha256(b'').digest();zeros=bytes(32)
        early=hmac.digest(zeros,zeros,'sha256')
        hs=hmac.digest(expand(early,b'derived',empty,32),z,'sha256')
        c=expand(hs,b'c hs traffic',transcript,32);s=expand(hs,b's hs traffic',transcript,32)
        master=hmac.digest(expand(hs,b'derived',empty,32),zeros,'sha256')
        expected=master+b''.join(expand(k,b'key',b'',16)+expand(k,b'iv',b'',12) for k in (c,s))
        expected+=expand(c,b'finished',b'',32)+expand(s,b'finished',b'',32)
        self.assertEqual(evaluate('paper-tls13-handshake',z,transcript,152),expected)
        c=expand(master,b'c ap traffic',transcript,32);s=expand(master,b's ap traffic',transcript,32)
        expected=b''.join(expand(k,b'key',b'',16)+expand(k,b'iv',b'',12) for k in (c,s))
        self.assertEqual(evaluate('paper-tls13-application',master,transcript,56),expected)

    def test_cached_aes_gcm_matches_openssl_and_rejects_bad_tag(self):
        key=secrets.token_bytes(16)
        material=evaluate('paper-aes-precompute',key,b'\0',256)
        for length in (1,16,17,47,48):
            plain,iv=secrets.token_bytes(length),secrets.token_bytes(12)
            aad=b'\x17\x03\x03'+(length+16).to_bytes(2,'big')
            reference=AESGCM(key).encrypt(iv,plain,aad)
            sealed=evaluate('paper-aes-seal',material[:176],iv+plain,length+16)
            c,mask=sealed[:-16],sealed[-16:]
            gh=ghash_share(material[176:],aad,c)
            self.assertEqual(c+xor(mask,gh),reference)
            tag=reference[-16:]
            result=evaluate('paper-aes-open',material[:176],iv+c+gh+tag,length+16)
            self.assertEqual(result,bytes(15)+b'\x01'+plain)
            bad=evaluate('paper-aes-open',material[:176],iv+c+gh+xor(tag,b'\x01'+bytes(15)),length+16)
            self.assertEqual(bad,bytes(length+16))

if __name__=='__main__':unittest.main()
