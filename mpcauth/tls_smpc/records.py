"""Public framing for the fixed TLS 1.2 AES-GCM/MFL512 experiment."""

from .errors import SessionAbortedError

CCS, ALERT, HANDSHAKE, APPLICATION = 20, 21, 22, 23
VERSION = b"\x03\x03"
MAX_PLAINTEXT = 512
MAX_CIPHERTEXT = MAX_PLAINTEXT + 24  # explicit nonce + full authentication tag
CHANGE_CIPHER_SPEC = b"\x14\x03\x03\x00\x01\x01"
FINISHED_HEADER = b"\x14\x00\x00\x0c"


def header(kind, size):
    if type(kind) is not int or kind not in (CCS, ALERT, HANDSHAKE, APPLICATION) or type(size) is not int or not 0 <= size <= MAX_CIPHERTEXT:
        raise SessionAbortedError("invalid TLS record header")
    return bytes([kind]) + VERSION + size.to_bytes(2, "big")


def parse(wire):
    if type(wire) is not bytes or len(wire) < 5:
        raise SessionAbortedError("truncated TLS record")
    kind, size = wire[0], int.from_bytes(wire[3:5], "big")
    if wire[:5] != header(kind, size) or len(wire) != size+5:
        raise SessionAbortedError("TLS record version or length mismatch")
    return kind, wire[5:]


def aad(sequence, kind, length):
    if type(sequence) is not int or not 0 <= sequence < 2**64 or not 0 <= length <= MAX_PLAINTEXT:
        raise SessionAbortedError("TLS sequence exhausted or invalid plaintext length")
    return sequence.to_bytes(8, "big") + header(kind, length)


def public_share(value, index):
    return value if index == 1 else bytes(len(value))
