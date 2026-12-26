"""Bounded AES/GCM contracts. Secret data is always one participant's XOR share."""

from dataclasses import dataclass, field, replace

from .config import digest, identifier
from .contracts import hex_digest, sequence_number
from .errors import ContractError

AEAD_PROTOCOL = "tls-smpc-aead/v1"
AES128_BLOCK = "aes128-block"
GCM_ENCRYPT = "gcm-encrypt"
GCM_DECRYPT = "gcm-decrypt"
MAX_DATA_BYTES = 512
MAX_AAD_BYTES = 256


@dataclass(frozen=True)
class AeadRequest:
    session_id: str
    participant_id: str
    sequence: int
    key_id: str
    mode: str
    data: bytes = field(repr=False)
    secret: bool = True
    nonce: bytes = b""
    aad: bytes = b""
    tag: bytes = b""
    online_public: bool = False

    def __post_init__(self):
        hex_digest(self.session_id, "session_id")
        hex_digest(self.key_id, "key_id")
        identifier(self.participant_id, "participant_id")
        sequence_number(self.sequence)
        if type(self.online_public) is not bool:
            raise ContractError("online_public must be boolean")
        if self.mode not in (AES128_BLOCK, GCM_ENCRYPT, GCM_DECRYPT):
            raise ContractError("unsupported AES/GCM mode")
        if type(self.data) is not bytes or len(self.data) > MAX_DATA_BYTES or type(self.secret) is not bool:
            raise ContractError("data must be 0..512 bytes with explicit boolean visibility")
        if any(type(v) is not bytes for v in (self.nonce, self.aad, self.tag)) or len(self.aad) > MAX_AAD_BYTES:
            raise ContractError("nonce/AAD/tag must be bytes; AAD limit is 256 bytes")
        if self.mode == AES128_BLOCK:
            if len(self.data) != 16 or self.nonce or self.aad or self.tag:
                raise ContractError("AES block mode requires exactly 16 bytes and no GCM parameters")
        elif len(self.nonce) != 12:
            raise ContractError("GCM v1 requires a 12-byte nonce")
        elif self.mode == GCM_DECRYPT:
            if self.secret or len(self.tag) != 16:
                raise ContractError("GCM decrypt requires public ciphertext and a full 16-byte tag")
        elif self.tag:
            raise ContractError("GCM encrypt does not accept a supplied tag")

    def public_descriptor(self):
        value = dict(protocol=AEAD_PROTOCOL, session_id=self.session_id, sequence=self.sequence,
                    key_id=self.key_id, mode=self.mode, data_kind="secret" if self.secret else "public",
                    data_bytes=len(self.data), data_hex="" if self.secret else self.data.hex(),
                    nonce_hex=self.nonce.hex(), aad_hex=self.aad.hex(), tag_hex=self.tag.hex())
        if self.online_public:
            value["online_public"] = True
        return value

    def preparation_template(self):
        """Public dimensions/binding only; ciphertext/nonce/AAD/tag arrive online.

        All parties supply the same public values, checked inside the circuit.
        This never precomputes or predicts ciphertext or tags.
        """
        return replace(self, online_public=True, data=bytes(len(self.data)),
                       nonce=bytes(len(self.nonce)), aad=bytes(len(self.aad)), tag=bytes(len(self.tag)))

    def online_public_bytes(self):
        return (b"" if self.secret else self.data)+self.nonce+self.aad+self.tag

    @property
    def operation_id(self):
        return digest(self.public_descriptor())

    def validate_for(self, session, participant_id):
        session.cluster.participant(participant_id)
        if self.session_id != session.session_id or self.participant_id != participant_id:
            raise ContractError("AEAD request belongs to another session or participant")
        return self


@dataclass(frozen=True)
class AeadResult:
    operation_id: str
    participant_id: str
    mode: str
    share: bytes = field(default=None, repr=False)
    ciphertext: bytes = None
    tag: bytes = None

    def validate_for(self, request):
        if (self.operation_id != request.operation_id or self.participant_id != request.participant_id
                or self.mode != request.mode):
            raise ContractError("AEAD result binding mismatch")
        if request.mode == GCM_ENCRYPT:
            valid = (self.share is None and type(self.ciphertext) is bytes and len(self.ciphertext) == len(request.data)
                     and type(self.tag) is bytes and len(self.tag) == 16)
        else:
            valid = (type(self.share) is bytes and len(self.share) == len(request.data)
                     and self.ciphertext is None and self.tag is None)
        if not valid:
            raise ContractError("invalid AEAD result visibility or length")
        return self
