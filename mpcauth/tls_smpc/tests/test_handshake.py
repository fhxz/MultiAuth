from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from test_services.certificates import DEFAULT_SERVER_NAME, generate
from tls_smpc import BackendUnavailableError, open_session
from tls_smpc.config import load_node, local_cluster
from tls_smpc.contracts import SessionRequest, Target
from tls_smpc.handshake import HandshakeError, HandshakeState, Phase, ServerVerifier
from tls_smpc.handshake.codec import (ALERT, CERTIFICATE, CLIENT_HELLO, MAX_CERTIFICATE,
    MAX_FLIGHT, MAX_HANDSHAKE, RecordDecoder, HandshakeDecoder, SERVER_HELLO,
    SERVER_HELLO_DONE, SERVER_KEY_EXCHANGE, encode_handshake, encode_record, encode_records,
    parse_certificate, parse_server_hello, parse_server_key_exchange, vector)
from tls_smpc.handshake.policy import (CIPHER_SUITE, EMS, GROUPS, POINT_FORMATS, PROFILE,
    RENEGOTIATION, RSA_SHA256, SIGNATURE_ALGORITHMS, SNI, validate_server_hello)
from tls_smpc.key_exchange import GENERATOR, GY, P

CLIENT_RANDOM = bytes(range(32))
SERVER_RANDOM = bytes(range(32, 64))
DEFAULT_EXTENSIONS = ((SNI, b""), (POINT_FORMATS, b"\x01\x00"), (EMS, b""), (RENEGOTIATION, b"\x00"))


def hello_body(extensions=DEFAULT_EXTENSIONS, version=b"\x03\x03", cipher=CIPHER_SUITE,
               compression=0, random=SERVER_RANDOM, session_id=b""):
    encoded = b"".join(k.to_bytes(2, "big") + vector(v, 2) for k, v in extensions)
    return version + random + vector(session_id, 1) + cipher.to_bytes(2, "big") + bytes([compression]) + vector(encoded, 2)


def certificate_body(chain):
    return vector(b"".join(vector(cert, 3) for cert in chain), 3)


class HandshakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="handshake-tests-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.gateway = cls.root / "gateway"
        generate(cls.gateway)
        cls.ca_pem = (cls.gateway / "ca.pem").read_bytes()
        cls.ca = x509.load_pem_x509_certificate(cls.ca_pem)
        cls.ca_key = serialization.load_pem_private_key((cls.gateway / "ca.key").read_bytes(), None)
        cls.leaf = x509.load_pem_x509_certificate((cls.gateway / "server.pem").read_bytes())
        cls.leaf_der = cls.leaf.public_bytes(serialization.Encoding.DER)
        cls.key = serialization.load_pem_private_key((cls.gateway / "server.key").read_bytes(), None)
        cls.verifier = ServerVerifier(cls.ca_pem)
        generate(cls.root / "other")
        cls.other_ca = (cls.root / "other/ca.pem").read_bytes()

    def session(self, count=3):
        return SessionRequest(local_cluster(count), "sms-handshake", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, DEFAULT_SERVER_NAME, "direct_tls", PROFILE))

    def state(self, session=None, participant_id="node-1", client_random=CLIENT_RANDOM, verifier=None):
        return HandshakeState(session or self.session(), participant_id, client_random, verifier or self.verifier)

    def messages(self, chain=None, hello=None, point=GENERATOR, client_random=CLIENT_RANDOM,
                 server_random=SERVER_RANDOM, parameters=None, algorithm=RSA_SHA256):
        parameters = parameters or b"\x03\x00\x17" + vector(point, 1)
        signature = self.key.sign(client_random+server_random+parameters, padding.PKCS1v15(), hashes.SHA256())
        return [encode_handshake(SERVER_HELLO, hello if hello is not None else hello_body(random=server_random)),
                encode_handshake(CERTIFICATE, certificate_body(chain or (self.leaf_der,))),
                encode_handshake(SERVER_KEY_EXCHANGE, parameters + algorithm + vector(signature, 2)),
                encode_handshake(SERVER_HELLO_DONE, b"")]

    def accepted(self, messages=None, state=None):
        state = state or self.state()
        state.feed(encode_records(b"".join(messages or self.messages())))
        return state.verified_server()

    def rejected(self, messages=None, wire=None, state=None):
        state = state or self.state()
        with self.assertRaises(HandshakeError):
            state.feed(wire if wire is not None else encode_records(b"".join(messages)))
            state.verified_server()
        self.assertEqual(state.phase, Phase.ABORTED)
        with self.assertRaises(HandshakeError):
            state.feed(encode_records(b"".join(self.messages())))
        with self.assertRaises(HandshakeError):
            state.verified_server()

    def issue(self, *, names=(DEFAULT_SERVER_NAME,), eku=(ExtendedKeyUsageOID.SERVER_AUTH,),
              usage=True, before=-1, after=1, is_ca=False, public_key=None, issuer=None, signer=None,
              omit=(), unknown_critical=False):
        now = datetime.now(timezone.utc)
        signer = signer or self.ca_key
        issuer = issuer or self.ca.subject
        public_key = public_key or self.key.public_key()
        builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DEFAULT_SERVER_NAME)]))
            .issuer_name(issuer).public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(now+timedelta(days=before)).not_valid_after(now+timedelta(days=after))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False))
        if "usage" not in omit:
            builder = builder.add_extension(x509.KeyUsage(usage, False, True, False, False, is_ca, is_ca, False, False), True)
        if "eku" not in omit:
            builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), False)
        if "san" not in omit:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
        if unknown_critical:
            builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4.5"), b"\x05\x00"), True)
        return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def test_real_openssl_server_flight_memory_bio(self):
        state = self.state()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.gateway / "server.pem", self.gateway / "server.key")
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        server = context.wrap_bio(incoming, outgoing, server_side=True)
        incoming.write(state.client_records())
        with self.assertRaises(ssl.SSLWantReadError):
            server.do_handshake()
        wire = outgoing.read()
        self.assertTrue(wire)
        for offset in range(0, len(wire), 7):
            state.feed(wire[offset:offset+7])
        result = state.verified_server()
        self.assertEqual(len(result.server_public_key), 65)
        self.assertFalse(result.public_descriptor()["tls_session_available"])
        self.assertEqual(result.certificate_digest, hashlib.sha256(self.leaf_der).hexdigest())
        self.assertEqual(state.phase, Phase.SERVER_VERIFIED)
        local = load_node(Path(__file__).resolve().parents[1] / "config/node-1.example.json", state.session.cluster)
        with self.assertRaises(BackendUnavailableError):
            open_session(state.session, local)

    def test_common_client_hello_and_two_three_four_party_results(self):
        for count in (2, 3, 4):
            session = self.session(count)
            states = [self.state(session, p.id) for p in session.cluster.participants]
            self.assertEqual(len({s.client_records() for s in states}), 1)
            results = [self.accepted(state=s) for s in states]
            self.assertEqual(len({r.agreement_digest for r in results}), 1)
            requests = [r.key_exchange_request(0, "c"*64) for r in results]
            self.assertEqual(len({r.operation_id for r in requests}), 1)
            self.assertTrue(all(r.server_public_key == GENERATOR for r in requests))
            self.assertEqual([r.participant_id for r in requests], [p.id for p in session.cluster.participants])
            for request in requests:
                request.validate_for(session, request.participant_id)

    def test_transcript_is_exact_and_fragmentation_independent(self):
        messages = self.messages()
        expected = hashlib.sha256(self.state().client_hello+b"".join(messages)).hexdigest()
        for record_size, chunk in ((16384, 65536), (1, 1), (7, 3), (31, 17)):
            state = self.state()
            wire = encode_records(b"".join(messages), record_size)
            for i in range(0, len(wire), chunk):
                state.feed(wire[i:i+chunk])
            self.assertEqual(state.verified_server().transcript_digest, expected)
            self.assertEqual(state.transcript, state.client_hello+b"".join(messages))

    def test_client_hello_offers_only_fixed_profile(self):
        from tls_smpc.handshake.codec import Reader, parse_extensions
        hello = HandshakeDecoder().feed(self.state().client_hello)[0]
        self.assertEqual(hello.kind, CLIENT_HELLO)
        reader = Reader(hello.body)
        self.assertEqual(reader.take(2), b"\x03\x03")
        self.assertEqual(reader.take(32), CLIENT_RANDOM)
        self.assertEqual(reader.vector(1, 32), b"")
        self.assertEqual(reader.vector(2, 65535), CIPHER_SUITE.to_bytes(2, "big"))
        self.assertEqual(reader.vector(1, 255), b"\x00")
        extensions = dict(parse_extensions(reader))
        self.assertEqual(extensions[GROUPS], b"\x00\x02\x00\x17")
        self.assertEqual(extensions[SIGNATURE_ALGORITHMS], vector(RSA_SHA256, 2))
        self.assertEqual(extensions[EMS], b"")
        self.assertEqual(extensions[RENEGOTIATION], b"\x00")
        for value in (b"", b"0"*31, "0"*32):
            with self.assertRaises(HandshakeError):
                self.state(client_random=value)
        with self.assertRaises(HandshakeError):
            self.state(replace(self.session(), target=replace(self.session().target, tls_profile="unknown")))

    def test_policy_rejects_downgrade_compression_and_bad_extensions(self):
        cases = [dict(version=b"\x03\x01"), dict(cipher=0x009c), dict(compression=1),
                 dict(session_id=b"x"*33)]
        cases += [dict(extensions=tuple(p for p in DEFAULT_EXTENSIONS if p[0] != ext)) for ext in (EMS, RENEGOTIATION)]
        cases += [dict(extensions=DEFAULT_EXTENSIONS+((ext, b""),)) for ext in (EMS, 35, 16, SIGNATURE_ALGORITHMS)]
        for ext, value in ((EMS, b"x"), (RENEGOTIATION, b"\x01x"), (SNI, b"x"),
                           (POINT_FORMATS, b"\x01\x01"), (POINT_FORMATS, b"\x02\x00\x00")):
            cases.append(dict(extensions=tuple((k, value if k == ext else v) for k, v in DEFAULT_EXTENSIONS)))
        for case in cases:
            with self.subTest(case=case):
                self.rejected(self.messages(hello=hello_body(**case)))

    def test_supported_openssl_point_format_list(self):
        extensions = tuple((k, b"\x03\x00\x01\x02" if k == POINT_FORMATS else v) for k, v in DEFAULT_EXTENSIONS)
        validate_server_hello(parse_server_hello(hello_body(extensions=extensions)))

    def test_wrong_message_order_duplicates_and_client_auth_are_rejected(self):
        messages = self.messages()
        cases = [messages[1:], [messages[1], messages[0], *messages[2:]],
                 [messages[0], messages[0], *messages[1:]],
                 [*messages[:3], encode_handshake(13, b""), messages[3]],
                 messages+[messages[3]], [*messages[:3], encode_handshake(SERVER_HELLO_DONE, b"x")]]
        for case in cases:
            with self.subTest(types=[m[0] for m in case]):
                self.rejected(case)

    def test_truncation_alert_ccs_and_trailing_partial_data_fail_closed(self):
        wire = encode_records(b"".join(self.messages()))
        for data in (wire[:-1], wire+b"\x16", wire+encode_record(b"\x01"),
                     encode_record(b"\x02\x28", ALERT), b"\x14\x03\x03\x00\x01\x01",
                     b"\x17\x03\x03\x00\x01x", b"\x16\x03\x01\x00\x01x"):
            with self.subTest(tail=data[-5:]):
                self.rejected(wire=data)
        state = self.state()
        self.accepted(state=state)
        with self.assertRaises(HandshakeError):
            state.end_of_stream()
        self.assertEqual(state.phase, Phase.ABORTED)

    def test_server_key_exchange_signature_binds_both_randoms_and_point(self):
        for changes in (dict(client_random=b"x"*32), dict(server_random=b"x"*32, hello=hello_body()),
                        dict(algorithm=b"\x05\x01")):
            self.rejected(self.messages(**changes))
        messages = self.messages()
        body = bytearray(messages[2][4:])
        body[-1] ^= 1
        self.rejected([*messages[:2], encode_handshake(SERVER_KEY_EXCHANGE, bytes(body)), messages[3]])
        other_point = b"\x04"+GENERATOR[1:33]+(P-GY).to_bytes(32, "big")
        body = bytearray(messages[2][4:]); body[4:69] = other_point
        self.rejected([*messages[:2], encode_handshake(SERVER_KEY_EXCHANGE, bytes(body)), messages[3]])
        exchange = parse_server_key_exchange(messages[2][4:])
        with self.assertRaises(HandshakeError):
            self.verifier.verify_signature(self.key.public_key(), replace(exchange, public_key=other_point),
                                           CLIENT_RANDOM, SERVER_RANDOM)

    def test_wrong_curve_and_invalid_point_rejected(self):
        for parameters in (b"\x03\x00\x18"+vector(GENERATOR, 1), b"\x01\x00\x17"+vector(GENERATOR, 1),
                           b"\x03\x00\x17"+vector(b"\x04"+b"\0"*64, 1),
                           b"\x03\x00\x17"+vector(b"\x02"+GENERATOR[1:33], 1)):
            self.rejected(self.messages(parameters=parameters))

    def test_unknown_root_wrong_hostname_time_usage_and_san_rejected(self):
        self.rejected(self.messages(), state=self.state(verifier=ServerVerifier(self.other_ca)))
        cases = [dict(names=("wrong.example.test",)), dict(before=-3, after=-2), dict(before=1, after=2),
                 dict(usage=False), dict(eku=(ExtendedKeyUsageOID.CLIENT_AUTH,)), dict(is_ca=True),
                 dict(omit=("san",)), dict(omit=("usage",)), dict(omit=("eku",)), dict(unknown_critical=True)]
        for case in cases:
            with self.subTest(case=case):
                self.rejected(self.messages(chain=(self.issue(**case),)))

    def test_weak_rsa_and_ec_certificates_rejected(self):
        keys = (rsa.generate_private_key(public_exponent=65537, key_size=1024),
                ec.generate_private_key(ec.SECP256R1()))
        for key in keys:
            self.rejected(self.messages(chain=(self.issue(public_key=key.public_key()),)))

    def test_intermediate_chain_and_single_label_wildcard(self):
        intermediate_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        intermediate_der = self.issue(is_ca=True, public_key=intermediate_key.public_key())
        intermediate = x509.load_der_x509_certificate(intermediate_der)
        leaf = self.issue(issuer=intermediate.subject, signer=intermediate_key)
        self.accepted(self.messages(chain=(leaf, intermediate_der)))
        wildcard = self.issue(names=("*.example.test",))
        self.accepted(self.messages(chain=(wildcard,)))
        for host in ("nested.sms-gateway.example.test", "example.test"):
            session = replace(self.session(), target=replace(self.session().target, server_name=host))
            self.rejected(self.messages(chain=(wildcard,)), state=self.state(session))

    def test_malformed_vectors_der_and_resource_limits(self):
        for body in (b"", b"\0\0\0", b"\0\0\x05abc", certificate_body((self.leaf_der,))+b"x",
                     certificate_body((b"x"*(MAX_CERTIFICATE+1),)), certificate_body((self.leaf_der,)*9)):
            with self.assertRaises(HandshakeError):
                parse_certificate(body)
        for der in (b"nonsense", self.leaf_der+b"x"):
            self.rejected(self.messages(chain=(der,)))
        for wire in (b"\x16\x03\x03\xff\xff", encode_record(b"\x0b"+(MAX_HANDSHAKE+1).to_bytes(3, "big")),
                     b"x"*(MAX_FLIGHT+1), b"\x16\x03\x03\0\0"):
            self.rejected(wire=wire)

    def test_trust_snapshot_is_immutable_and_not_taken_from_server_chain(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"roots.pem"
            path.write_bytes(self.ca_pem)
            verifier = ServerVerifier.from_file(path)
            path.write_bytes(self.other_ca)
            self.accepted(state=self.state(verifier=verifier))
            with self.assertRaises(FrozenInstanceError):
                verifier.ca_pem = self.other_ca
        other_leaf = x509.load_pem_x509_certificate((self.root / "other/server.pem").read_bytes())
        other_ca = x509.load_pem_x509_certificate(self.other_ca)
        self.rejected(self.messages(chain=(other_leaf.public_bytes(serialization.Encoding.DER),
                                           other_ca.public_bytes(serialization.Encoding.DER))))
        with self.assertRaises(HandshakeError):
            ServerVerifier((self.gateway / "server.pem").read_bytes())

    def test_openssl_errors_and_timeout_abort_without_result(self):
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired("openssl", 10)):
            with patch("tls_smpc.handshake.verification.subprocess.run", side_effect=failure):
                self.rejected(self.messages())

    def test_session_and_hello_bindings_cannot_be_reassigned(self):
        state = self.state()
        for name, value in (("session", self.session(2)), ("participant_id", "node-2"),
                            ("client_random", b"x"*32), ("client_hello", b""),
                            ("verifier", ServerVerifier(self.other_ca))):
            with self.assertRaises(AttributeError):
                setattr(state, name, value)
        self.accepted(state=state)

    @unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1", "enable local TCP gateway probe")
    def test_independent_sms_gateway_server_flight(self):
        from test_services.demo import stop, wait_address
        with tempfile.TemporaryDirectory(prefix="handshake-gateway-") as temp:
            root = Path(temp)
            log_path = root / "gateway.log"
            with log_path.open("w") as log:
                process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve",
                    "--port", "0", "--cert-file", str(self.gateway / "server.pem"),
                    "--key-file", str(self.gateway / "server.key"),
                    "--api-key-file", str(self.gateway / "api-key.txt"), "--state-dir", str(root / "state")],
                    cwd=Path(__file__).resolve().parents[2], stdout=log, stderr=subprocess.STDOUT)
                try:
                    host, port = wait_address(process, log_path)
                    session = replace(self.session(), target=replace(self.session().target, host=host, port=port))
                    states = [self.state(session, p.id) for p in session.cluster.participants]
                    with socket.create_connection((host, port), timeout=5) as connection:
                        connection.sendall(states[0].client_records())
                        while states[0].phase != Phase.SERVER_VERIFIED:
                            data = connection.recv(4096)
                            if not data:
                                states[0].end_of_stream()
                            for state in states:
                                state.feed(data)
                        results = [state.verified_server() for state in states]
                    self.assertEqual(len({r.agreement_digest for r in results}), 1)
                    self.assertTrue(all(len(r.server_public_key) == 65 for r in results))
                finally:
                    stop(process)


if __name__ == "__main__":
    unittest.main()
