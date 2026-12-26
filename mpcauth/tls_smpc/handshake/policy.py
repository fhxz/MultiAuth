"""One immutable, deliberately narrow TLS 1.2 full-handshake policy."""

from ..config import digest, dns_name
from .codec import CLIENT_HELLO, TLS12, HandshakeError, encode_handshake, vector

PROFILE = "tls12-ecdhe-rsa-aes128-gcm-sha256-v1"
RECORD_PROFILE = "tls12-ecdhe-rsa-aes128-gcm-sha256-mfl512-v1"
POLICY = "tls-smpc-public-handshake/v1"
CIPHER_SUITE = 0xc02f
RSA_SHA256 = b"\x04\x01"  # TLS 1.2 SHA256 + RSA PKCS#1 v1.5
SNI, MFL, GROUPS, POINT_FORMATS, SIGNATURE_ALGORITHMS, EMS, RENEGOTIATION = 0, 1, 10, 11, 13, 23, 0xff01


def descriptor(profile=PROFILE):
    if profile not in (PROFILE, RECORD_PROFILE):
        raise HandshakeError("unsupported TLS profile")
    value = dict(schema=POLICY, profile=profile, version="TLS1.2", cipher_suite=CIPHER_SUITE,
                group="secp256r1", signature="rsa_pkcs1_sha256", require_ems=True,
                require_secure_renegotiation_signal=True, renegotiation=False,
                session_resumption=False, client_authentication=False, compression=False)
    if profile == RECORD_PROFILE:
        value["max_fragment_length"] = 512
    return value


def policy_digest(profile=PROFILE):
    return digest(descriptor(profile))


def client_hello(server_name, client_random, profile=PROFILE):
    descriptor(profile)
    dns_name(server_name, "server_name")
    if type(client_random) is not bytes or len(client_random) != 32:
        raise HandshakeError("all nodes must supply the same agreed 32-byte client random")
    extensions = (
        (SNI, vector(b"\x00" + vector(server_name.encode("ascii"), 2), 2)),
        (GROUPS, b"\x00\x02\x00\x17"),
        (POINT_FORMATS, b"\x01\x00"),
        (SIGNATURE_ALGORITHMS, vector(RSA_SHA256, 2)),
        (EMS, b""),
        (RENEGOTIATION, b"\x00"),
    )
    if profile == RECORD_PROFILE:
        extensions += ((MFL, b"\x01"),)
    encoded = b"".join(kind.to_bytes(2, "big") + vector(value, 2) for kind, value in extensions)
    body = (TLS12 + client_random + b"\x00" + vector(CIPHER_SUITE.to_bytes(2, "big"), 2)
            + b"\x01\x00" + vector(encoded, 2))
    return encode_handshake(CLIENT_HELLO, body)


def validate_server_hello(hello, profile=PROFILE):
    descriptor(profile)
    if hello.version != TLS12 or hello.cipher_suite != CIPHER_SUITE or hello.compression != 0:
        raise HandshakeError("server selected an unsupported TLS version, cipher or compression")
    extensions = dict(hello.extensions)
    allowed = {SNI, POINT_FORMATS, EMS, RENEGOTIATION}
    if profile == RECORD_PROFILE:
        allowed.add(MFL)
        if extensions.get(MFL) != b"\x01":
            raise HandshakeError("server must negotiate max_fragment_length=512")
    if set(extensions) - allowed:
        raise HandshakeError("unsolicited or unsupported ServerHello extension")
    if extensions.get(EMS) != b"":
        raise HandshakeError("extended master secret is required")
    if extensions.get(RENEGOTIATION) != b"\x00":
        raise HandshakeError("initial secure renegotiation signal is required")
    if SNI in extensions and extensions[SNI] != b"":
        raise HandshakeError("invalid server_name acknowledgement")
    if POINT_FORMATS in extensions:
        formats = extensions[POINT_FORMATS]
        if (len(formats) < 2 or formats[0] != len(formats)-1 or 0 not in formats[1:]
                or len(set(formats[1:])) != len(formats)-1):
            raise HandshakeError("server does not support valid uncompressed point format")
    return hello
