"""Local server authentication using an explicit trust snapshot and OpenSSL 3.

cryptography parses X.509 and verifies the TLS RSA signature; OpenSSL performs
certificate path/purpose/time/name/constraint validation. Neither opens sockets.
"""

import hashlib
from dataclasses import dataclass
from pathlib import Path
import subprocess
import tempfile

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from ..config import dns_name
from ..key_exchange import validate_point
from .codec import (HandshakeError, MAX_CERTIFICATE, MAX_CERTIFICATES, MAX_FLIGHT,
                    ServerKeyExchange, require_bytes, vector)
from .policy import RSA_SHA256


def _dns_matches(pattern, host):
    # Restrict wildcard matching to an entire, single leftmost label.
    pattern = pattern.lower()
    try:
        if pattern.startswith("*."):
            suffix = pattern[2:]
            dns_name(suffix, "certificate DNS name")
            return suffix.count(".") >= 1 and host.split(".", 1)[1:] == [suffix]
        dns_name(pattern, "certificate DNS name")
        return pattern == host
    except ValueError:
        return False


def _der_certificate(data):
    if type(data) is not bytes or not 1 <= len(data) <= MAX_CERTIFICATE:
        raise HandshakeError("invalid DER certificate size")
    cert = x509.load_der_x509_certificate(data)
    if cert.public_bytes(serialization.Encoding.DER) != data:
        raise HandshakeError("certificate must use canonical DER without trailing bytes")
    return cert


@dataclass(frozen=True, init=False)
class ServerVerifier:
    ca_pem: bytes
    trust_digest: str

    def __init__(self, ca_pem):
        require_bytes(ca_pem)
        if not 1 <= len(ca_pem) <= MAX_FLIGHT:
            raise HandshakeError("invalid gateway trust store size")
        try:
            roots = x509.load_pem_x509_certificates(ca_pem)
            if not 1 <= len(roots) <= 32:
                raise HandshakeError("invalid gateway trust root count")
            for root in roots:
                if not root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    raise HandshakeError("gateway trust store must contain CA certificates")
            # Snapshot parsed certificates, not a mutable path or ambient system store.
            snapshot = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in roots)
            object.__setattr__(self, "ca_pem", snapshot)
            object.__setattr__(self, "trust_digest", hashlib.sha256(snapshot).hexdigest())
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm) as exc:
            raise HandshakeError("invalid gateway trust certificates") from exc

    @classmethod
    def from_file(cls, path):
        try:
            # Bound the read before parsing an untrusted/misconfigured file.
            with Path(path).open("rb") as source:
                return cls(source.read(MAX_FLIGHT+1))
        except OSError as exc:
            raise HandshakeError("cannot read gateway trust certificates") from exc

    def verify_chain(self, chain, server_name):
        dns_name(server_name, "server_name")
        if type(chain) is not tuple or not 1 <= len(chain) <= MAX_CERTIFICATES:
            raise HandshakeError("invalid server certificate chain")
        try:
            certificates = [_der_certificate(data) for data in chain]
            leaf = certificates[0]
            if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise HandshakeError("server leaf certificate cannot be a CA")
            if not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature:
                raise HandshakeError("server certificate lacks digitalSignature usage")
            if ExtendedKeyUsageOID.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
                raise HandshakeError("server certificate lacks serverAuth usage")
            names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            if not any(_dns_matches(name, server_name) for name in names):
                raise HandshakeError("gateway hostname does not match a certificate DNS SAN")
            key = leaf.public_key()
            if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 8192:
                raise HandshakeError("ECDHE_RSA requires a 2048..8192-bit RSA certificate")
            with tempfile.TemporaryDirectory(prefix="tls-server-verify-") as temporary:
                root = Path(temporary)
                (root / "roots.pem").write_bytes(self.ca_pem)
                (root / "leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
                command = ["openssl", "verify", "-CAfile", str(root / "roots.pem"),
                    "-no-CApath", "-no-CAstore", "-x509_strict", "-auth_level", "2",
                    "-purpose", "sslserver", "-verify_hostname", server_name,
                    "-verify_depth", str(MAX_CERTIFICATES)]
                if len(certificates) > 1:
                    (root / "chain.pem").write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM)
                                                             for c in certificates[1:]))
                    command += ["-untrusted", str(root / "chain.pem")]
                command.append(str(root / "leaf.pem"))
                process = subprocess.run(command, capture_output=True, timeout=10)
                if process.returncode != 0:
                    raise HandshakeError("gateway certificate path, validity, purpose or hostname verification failed")
            return key
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension,
                UnsupportedAlgorithm, OSError, subprocess.SubprocessError) as exc:
            raise HandshakeError("server certificate verification failed") from exc

    def verify_signature(self, key, exchange, client_random, server_random):
        if (not isinstance(exchange, ServerKeyExchange) or exchange.signature_algorithm != RSA_SHA256
                or not isinstance(key, rsa.RSAPublicKey)
                or len(exchange.signature) != (key.key_size+7)//8):
            raise HandshakeError("unsupported ServerKeyExchange signature algorithm or length")
        try:
            validate_point(exchange.public_key)
        except ValueError as exc:
            raise HandshakeError("invalid signed P-256 point") from exc
        if exchange.parameters != b"\x03\x00\x17" + vector(exchange.public_key, 1):
            raise HandshakeError("ServerKeyExchange point differs from signed parameters")
        if any(type(value) is not bytes or len(value) != 32 for value in (client_random, server_random)):
            raise HandshakeError("invalid handshake randoms")
        try:
            key.verify(exchange.signature, client_random + server_random + exchange.parameters,
                       padding.PKCS1v15(), hashes.SHA256())
        except (InvalidSignature, ValueError, UnsupportedAlgorithm) as exc:
            raise HandshakeError("ServerKeyExchange signature verification failed") from exc
