"""P-256 ECDHE contracts. Only public points and this node's XOR share cross the API."""

from dataclasses import dataclass, field

from .config import digest, identifier
from .contracts import LocalShare, SHARE_ENCODING, hex_digest, sequence_number
from .errors import ContractError

KEX_PROTOCOL = "tls-smpc-ecdhe/v1"
GROUP = "secp256r1"
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
GENERATOR = b"\x04" + GX.to_bytes(32, "big") + GY.to_bytes(32, "big")


def validate_point(encoded):
    """Canonical, finite, uncompressed P-256 point; cofactor is one."""
    if type(encoded) is not bytes or len(encoded) != 65 or encoded[0] != 4:
        raise ContractError("expected a 65-byte uncompressed P-256 point")
    x, y = int.from_bytes(encoded[1:33], "big"), int.from_bytes(encoded[33:], "big")
    if x >= P or y >= P or (y*y - x*x*x + 3*x - B) % P:
        raise ContractError("noncanonical or off-curve P-256 point")
    return x, y


@dataclass(frozen=True)
class KeyExchangeRequest:
    session_id: str
    participant_id: str
    sequence: int
    context_id: str
    server_public_key: bytes
    transcript_digest: str
    group: str = GROUP

    def __post_init__(self):
        hex_digest(self.session_id, "session_id")
        identifier(self.participant_id, "participant_id")
        sequence_number(self.sequence)
        hex_digest(self.context_id, "context_id")
        hex_digest(self.transcript_digest, "transcript_digest")
        if self.group != GROUP:
            raise ContractError("only secp256r1 ECDHE is implemented")
        validate_point(self.server_public_key)

    def public_descriptor(self):
        return dict(protocol=KEX_PROTOCOL, session_id=self.session_id, sequence=self.sequence,
                    context_id=self.context_id, group=self.group,
                    server_public_key=self.server_public_key.hex(),
                    transcript_digest=self.transcript_digest, output=SHARE_ENCODING)

    @property
    def operation_id(self):
        return digest(self.public_descriptor())

    def validate_for(self, session, participant_id):
        session.cluster.participant(participant_id)
        if self.session_id != session.session_id or self.participant_id != participant_id:
            raise ContractError("key exchange belongs to another session or participant")
        return self


@dataclass(frozen=True)
class KeyExchangeResult:
    operation_id: str
    participant_id: str
    client_public_key: bytes
    premaster_share: bytes = field(repr=False)

    def validate_for(self, request):
        if (self.operation_id != request.operation_id or self.participant_id != request.participant_id
                or type(self.premaster_share) is not bytes or len(self.premaster_share) != 32):
            raise ContractError("ECDHE result binding or share length mismatch")
        validate_point(self.client_public_key)
        return self

    def as_local_share(self, slot="premaster-secret"):
        """Direct input to the existing TLS 1.2 PRF; no reconstruction."""
        return LocalShare(slot, self.premaster_share)
