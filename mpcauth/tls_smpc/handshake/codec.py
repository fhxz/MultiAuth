"""Bounded TLS 1.2 plaintext record and handshake framing (no sockets or keys)."""

from dataclasses import dataclass

from ..errors import SessionAbortedError
from ..key_exchange import validate_point

TLS12 = b"\x03\x03"
HANDSHAKE, ALERT = 22, 21
CLIENT_HELLO, SERVER_HELLO, CERTIFICATE = 1, 2, 11
SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE, CLIENT_KEY_EXCHANGE = 12, 14, 16
MAX_RECORD = 16384
MAX_HANDSHAKE = 256 * 1024
MAX_FLIGHT = 512 * 1024
MAX_CERTIFICATE = 64 * 1024
MAX_CERTIFICATES = 8


class HandshakeError(SessionAbortedError):
    """Malformed, unsupported, unauthenticated or out-of-order handshake."""


def require_bytes(value):
    if type(value) is not bytes:
        raise HandshakeError("handshake data must be bytes")


class Reader:
    def __init__(self, data):
        require_bytes(data)
        self.data, self.offset = data, 0

    @property
    def remaining(self):
        return len(self.data) - self.offset

    def take(self, size):
        if size > self.remaining or size < 0:
            raise HandshakeError("truncated TLS vector")
        result = self.data[self.offset:self.offset+size]
        self.offset += size
        return result

    def integer(self, size):
        return int.from_bytes(self.take(size), "big")

    def vector(self, width, maximum, minimum=0):
        size = self.integer(width)
        if not minimum <= size <= maximum:
            raise HandshakeError("TLS vector exceeds allowed bounds")
        return self.take(size)

    def finish(self):
        if self.remaining:
            raise HandshakeError("unexpected trailing TLS bytes")


def vector(data, width):
    require_bytes(data)
    if type(width) is not int or width not in (1, 2, 3) or len(data) >= 1 << (8*width):
        raise HandshakeError("TLS vector cannot be encoded")
    return len(data).to_bytes(width, "big") + data


def encode_handshake(kind, body):
    require_bytes(body)
    if type(kind) is not int or not 0 <= kind <= 255 or len(body) > MAX_HANDSHAKE:
        raise HandshakeError("invalid handshake type or length")
    return bytes([kind]) + vector(body, 3)


def encode_record(payload, content_type=HANDSHAKE):
    require_bytes(payload)
    if type(content_type) is not int or content_type not in (HANDSHAKE, ALERT) or not 1 <= len(payload) <= MAX_RECORD:
        raise HandshakeError("invalid plaintext record")
    return bytes([content_type]) + TLS12 + vector(payload, 2)


def encode_records(handshake_bytes, fragment_size=MAX_RECORD):
    require_bytes(handshake_bytes)
    if (not handshake_bytes or len(handshake_bytes) > MAX_FLIGHT or type(fragment_size) is not int
            or not 1 <= fragment_size <= MAX_RECORD):
        raise HandshakeError("invalid handshake record fragmentation")
    return b"".join(encode_record(handshake_bytes[i:i+fragment_size])
                    for i in range(0, len(handshake_bytes), fragment_size))


@dataclass(frozen=True)
class Record:
    content_type: int
    payload: bytes


@dataclass(frozen=True)
class Message:
    kind: int
    body: bytes
    raw: bytes


class RecordDecoder:
    """TCP chunks -> complete plaintext records. A decoder is single-flight."""
    def __init__(self):
        self.buffer = bytearray()
        self.received = 0

    def feed(self, data):
        require_bytes(data)
        self.received += len(data)
        if self.received > MAX_FLIGHT:
            raise HandshakeError("server flight exceeds byte budget")
        self.buffer.extend(data)
        records = []
        while len(self.buffer) >= 5:
            kind, version = self.buffer[0], bytes(self.buffer[1:3])
            size = int.from_bytes(self.buffer[3:5], "big")
            if version != TLS12 or kind not in (HANDSHAKE, ALERT) or not 1 <= size <= MAX_RECORD:
                raise HandshakeError("unsupported record type, version or length")
            if len(self.buffer) < 5+size:
                break
            records.append(Record(kind, bytes(self.buffer[5:5+size])))
            del self.buffer[:5+size]
        return records


class HandshakeDecoder:
    """Record payloads -> complete messages, including cross-record fragments."""
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        require_bytes(data)
        if len(self.buffer) + len(data) > MAX_FLIGHT:
            raise HandshakeError("handshake buffer exceeds byte budget")
        self.buffer.extend(data)
        messages = []
        while len(self.buffer) >= 4:
            size = int.from_bytes(self.buffer[1:4], "big")
            if size > MAX_HANDSHAKE:
                raise HandshakeError("handshake message exceeds byte budget")
            if len(self.buffer) < 4+size:
                break
            raw = bytes(self.buffer[:4+size])
            messages.append(Message(raw[0], raw[4:], raw))
            del self.buffer[:4+size]
        return messages


def parse_extensions(reader):
    if not reader.remaining:
        return ()
    extensions = Reader(reader.vector(2, 65535))
    reader.finish()
    items, seen = [], set()
    while extensions.remaining:
        kind = extensions.integer(2)
        value = extensions.vector(2, 65535)
        if kind in seen:
            raise HandshakeError("duplicate TLS extension")
        seen.add(kind)
        items.append((kind, value))
    return tuple(items)


@dataclass(frozen=True)
class ServerHello:
    version: bytes
    random: bytes
    session_id: bytes
    cipher_suite: int
    compression: int
    extensions: tuple


def parse_server_hello(body):
    reader = Reader(body)
    version, random = reader.take(2), reader.take(32)
    session_id = reader.vector(1, 32)
    cipher, compression = reader.integer(2), reader.integer(1)
    return ServerHello(version, random, session_id, cipher, compression, parse_extensions(reader))


def parse_certificate(body):
    reader = Reader(body)
    certificates = Reader(reader.vector(3, MAX_HANDSHAKE-3, 1))
    reader.finish()
    result = []
    while certificates.remaining:
        if len(result) >= MAX_CERTIFICATES:
            raise HandshakeError("certificate chain exceeds count limit")
        result.append(certificates.vector(3, MAX_CERTIFICATE, 1))
    return tuple(result)


@dataclass(frozen=True)
class ServerKeyExchange:
    public_key: bytes
    parameters: bytes
    signature_algorithm: bytes
    signature: bytes


def parse_server_key_exchange(body):
    reader = Reader(body)
    if reader.integer(1) != 3 or reader.integer(2) != 23:
        raise HandshakeError("only named_curve secp256r1 is supported")
    point = reader.vector(1, 65, 65)
    try:
        validate_point(point)
    except ValueError as exc:
        raise HandshakeError("invalid server P-256 point") from exc
    parameters = body[:reader.offset]
    algorithm = reader.take(2)
    signature = reader.vector(2, 1024, 256)
    reader.finish()
    return ServerKeyExchange(point, parameters, algorithm, signature)


def encode_client_key_exchange(public_key):
    try:
        validate_point(public_key)
    except ValueError as exc:
        raise HandshakeError("invalid client P-256 point") from exc
    return encode_handshake(CLIENT_KEY_EXCHANGE, vector(public_key, 1))
