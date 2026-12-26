import hashlib
import hmac
from pathlib import Path
import ssl
import tempfile
import unittest

from tls_smpc.handshake.codec import HandshakeError
from tls_smpc.handshake.verification import ServerVerifier
from tls_smpc.paper.ec import multiply
from tls_smpc.paper import wire
from tls_smpc.paper.primitives import hkdf_expand as expand
from test_services.certificates import generate

class PaperWireTests(unittest.TestCase):
    def test_openssl_handshake_and_invalid_finished(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'cert';generate(root)
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version=context.maximum_version=ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(root/'server.pem',root/'server.key');context.num_tickets=0
            incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
            server=context.wrap_bio(incoming,outgoing,server_side=True)
            random=bytes(range(32));hello=wire.client_hello('sms-gateway.example.test',random,multiply(71))
            incoming.write(b'\x16\x03\x03'+len(hello).to_bytes(2,'big')+hello)
            with self.assertRaises(ssl.SSLWantReadError):server.do_handshake()
            records=[];raw=outgoing.read()
            while raw:
                n=int.from_bytes(raw[3:5],'big');records.append(raw[:5+n]);raw=raw[5+n:]
            self.assertEqual([r[0] for r in records],[22,20,23,23,23,23])
            peer=wire.server_hello(records[0][5:],random)
            secret=multiply(71,peer)[1:33]
            transcript=hello+records[0][5:];th=hashlib.sha256(transcript).digest()
            zeros=bytes(32);empty=hashlib.sha256(b'').digest()
            hs=hmac.digest(expand(hmac.digest(zeros,zeros,'sha256'),b'derived',empty,32),secret,'sha256')
            c,s=(expand(hs,label,th,32) for label in (b'c hs traffic',b's hs traffic'))
            ck,ci=expand(c,b'key',b'',16),expand(c,b'iv',b'',12)
            sk,si=expand(s,b'key',b'',16),expand(s,b'iv',b'',12)
            sf=expand(s,b'finished',b'',32)
            clear=b''.join(wire.open_handshake_record(r,sk,si,i) for i,r in enumerate(records[2:]))
            verifier=ServerVerifier.from_file(root/'ca.pem')
            complete=wire.verify_server_flight(clear,transcript,verifier,'sms-gateway.example.test',sf)
            with self.assertRaises(ValueError):wire.verify_server_flight(clear[:-1]+bytes([clear[-1]^1]),transcript,verifier,'sms-gateway.example.test',sf)
            with self.assertRaisesRegex(HandshakeError,'hostname'):
                wire.verify_server_flight(clear,transcript,verifier,'different.example.test',sf)
            with self.assertRaises(ValueError):wire.server_hello(records[0][5:],b'x'*32)
            cf=hmac.digest(expand(c,b'finished',b'',32),hashlib.sha256(complete).digest(),'sha256')
            incoming.write(wire.seal_client_finished(cf,ck,ci));server.do_handshake()
            self.assertEqual(server.version(),'TLSv1.3')
            self.assertEqual(server.cipher()[0],'TLS_AES_128_GCM_SHA256')

if __name__=='__main__':unittest.main()
