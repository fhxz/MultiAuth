"""Client-side hashing and secret sharing for the MPCAuth question protocol.

The protocol treats a password as a special case of a security question.  For
the full security-question form, both the question ``q`` and answer ``a`` are
private inputs.  The client hashes and independently XOR-shares both values.
"""

from dataclasses import dataclass
import hashlib
import secrets
from typing import Tuple


HASH_ALGORITHM = "sha256"
HASH_SIZE_BYTES = 32


class UserProcessError(ValueError):
    """Raised for invalid user-process inputs."""


def xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != len(right):
        raise UserProcessError("XOR operands must have the same length")
    return bytes(a ^ b for a, b in zip(left, right))


def hash_secret(value: bytes) -> bytes:
    """Instantiate the paper's collision-resistant hash as SHA-256."""
    if not isinstance(value, bytes):
        raise UserProcessError("secret values must be bytes")
    return hashlib.sha256(value).digest()


def xor_secret_share(secret: bytes, server_count: int) -> Tuple[bytes, ...]:
    """Return N fresh XOR shares whose XOR reconstructs ``secret``."""
    if server_count < 2:
        raise UserProcessError("server_count must be at least 2")
    if not secret:
        raise UserProcessError("secret must not be empty")

    shares = [secrets.token_bytes(len(secret)) for _ in range(server_count - 1)]
    correction = secret
    for share in shares:
        correction = xor_bytes(correction, share)
    shares.append(correction)
    return tuple(shares)


@dataclass(frozen=True)
class Credential:
    """The q,a pair held by the user, never sent in plaintext to a server."""

    question: bytes
    answer: bytes


@dataclass(frozen=True)
class SharedCredential:
    """One ephemeral registration or authentication sharing of q and a."""

    question_hash: bytes
    answer_hash: bytes
    question_hash_shares: Tuple[bytes, ...]
    answer_hash_shares: Tuple[bytes, ...]


class UserProcess:
    """Owns plaintext q,a long enough to prepare one protocol message round."""

    def __init__(self, username: str, credential: Credential):
        if not username:
            raise UserProcessError("username must not be empty")
        if not credential.question or not credential.answer:
            raise UserProcessError("question and answer must not be empty")
        self.username = username
        self.credential = credential

    def prepare_shares(self, server_count: int) -> SharedCredential:
        """Hash q,a and independently generate fresh shares for this round."""
        question_hash = hash_secret(self.credential.question)
        answer_hash = hash_secret(self.credential.answer)
        return SharedCredential(
            question_hash=question_hash,
            answer_hash=answer_hash,
            question_hash_shares=xor_secret_share(question_hash, server_count),
            answer_hash_shares=xor_secret_share(answer_hash, server_count),
        )
