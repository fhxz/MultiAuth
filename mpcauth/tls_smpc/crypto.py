"""Local-share contracts for HMAC-SHA256 and TLS 1.2 P_SHA256 (RFC 5246 §5).

No reconstruction, cleartext reference implementation, or networking lives here.
Public bytes/lengths are deliberately visible; secret contents never enter IDs.
"""

from dataclasses import dataclass, field
import re
from typing import Union

from .config import digest, identifier
from .contracts import LocalShare, PublicBytes, SHARE_ENCODING, hex_digest, sequence_number
from .errors import ContractError

CRYPTO_PROTOCOL = "tls-smpc-crypto/v1"
HMAC_SHA256 = "hmac-sha256"
HMAC_SHA256_BATCH = "hmac-sha256-private-batch"
TLS12_PRF_SHA256 = "tls12-prf-sha256"
SHA256_SUFFIX = "sha256-public-prefix-suffix"
SMS_HTTP_REQUEST = "sms-http-request-v1"
BYTES_EQUAL = "bytes-equal-v1"
PAPER_ALGORITHMS = ("paper-tls13-handshake", "paper-tls13-application", "paper-aes-precompute", "paper-aes-seal", "paper-aes-open")
MAX_KEY_BYTES = 256
MAX_DATA_BYTES = 1024
MAX_LABEL_BYTES = 128
MAX_OUTPUT_BYTES = 128


@dataclass(frozen=True)
class CryptoRequest:
    session_id: str
    participant_id: str
    sequence: int
    algorithm: str
    key: LocalShare
    data: Union[PublicBytes, LocalShare]
    label: bytes = b""
    output_bytes: int = 32

    def __post_init__(self):
        hex_digest(self.session_id, "session_id")
        identifier(self.participant_id, "participant_id")
        sequence_number(self.sequence)
        if self.algorithm not in (HMAC_SHA256, HMAC_SHA256_BATCH, TLS12_PRF_SHA256, SHA256_SUFFIX, SMS_HTTP_REQUEST, BYTES_EQUAL) + PAPER_ALGORITHMS:
            raise ContractError("unsupported crypto algorithm")
        key_limit = MAX_DATA_BYTES if self.algorithm == BYTES_EQUAL else MAX_KEY_BYTES
        if not isinstance(self.key, LocalShare) or not 1 <= len(self.key.data) <= key_limit:
            raise ContractError("key must be a local XOR share within the algorithm's size limit")
        data_limit = 4096 if self.algorithm == HMAC_SHA256_BATCH else MAX_DATA_BYTES
        if not isinstance(self.data, (PublicBytes, LocalShare)) or not 1 <= len(self.data.data) <= data_limit:
            raise ContractError("message/seed must contain 1..1024 public or locally shared bytes")
        if isinstance(self.data, LocalShare) and self.data.slot == self.key.slot:
            raise ContractError("key and data slots must differ")
        if type(self.label) is not bytes or len(self.label) > MAX_LABEL_BYTES or any(b > 127 for b in self.label):
            raise ContractError("PRF label must be at most 128 ASCII bytes")
        output_limit = 256 if self.algorithm in PAPER_ALGORITHMS else 2048 if self.algorithm == HMAC_SHA256_BATCH else MAX_DATA_BYTES if self.algorithm == SMS_HTTP_REQUEST else MAX_OUTPUT_BYTES
        if type(self.output_bytes) is not int or not 1 <= self.output_bytes <= output_limit:
            raise ContractError("output_bytes must be an integer within the algorithm's size limit")
        if self.algorithm == HMAC_SHA256 and (self.label or self.output_bytes != 32):
            raise ContractError("HMAC-SHA256 requires an empty label and a full 32-byte output")
        if self.algorithm in PAPER_ALGORITHMS:
            if self.label or not isinstance(self.data, LocalShare):
                raise ContractError("paper circuits require unlabeled late local-share inputs")
            sizes = {"paper-tls13-handshake": (32, 32, 152), "paper-tls13-application": (32, 32, 56),
                     "paper-aes-precompute": (16, 1, 256)}
            if self.algorithm in sizes and (len(self.key.data), len(self.data.data), self.output_bytes) != sizes[self.algorithm]:
                raise ContractError("invalid paper circuit dimensions")
            if self.algorithm == "paper-aes-seal" and (len(self.key.data) != 176 or not 13 <= len(self.data.data) <= 60 or self.output_bytes != len(self.data.data)+4):
                raise ContractError("invalid paper seal dimensions")
            if self.algorithm == "paper-aes-open" and (len(self.key.data) != 176 or not 45 <= len(self.data.data) <= 92 or self.output_bytes != len(self.data.data)-28):
                raise ContractError("invalid paper open dimensions")
        if self.algorithm == HMAC_SHA256_BATCH:
            if (not isinstance(self, PrivateBatchRequest) or not isinstance(self.data, PublicBytes)
                    or self.output_bytes % 32 or not 64 <= self.output_bytes <= 2048
                    or re.fullmatch(rb"[1-9][0-9]{0,3}", self.label) is None
                    or len(self.data.data) != int(self.label)*(self.output_bytes//32)):
                raise ContractError("invalid private HMAC batch layout")
        if self.algorithm == BYTES_EQUAL and (self.label or self.output_bytes != 16 or len(self.key.data) != len(self.data.data)):
            raise ContractError("byte equality requires equal lengths and a 16-byte shared boolean")
        if self.algorithm == SMS_HTTP_REQUEST:
            if (len(self.key.data) != 178 or not isinstance(self.data, PublicBytes)
                    or self.output_bytes != len(self.data.data) or re.fullmatch(rb"[0-9]{1,4}:[0-9]{1,4}:[0-9]{1,4}", self.label) is None):
                raise ContractError("invalid fixed SMS request layout")
        if self.algorithm == SHA256_SUFFIX:
            if (len(self.key.data) != 1 or self.output_bytes != 32
                    or re.fullmatch(rb"[0-9a-f]{64}:(0|[1-9][0-9]{0,5})", self.label) is None):
                raise ContractError("SHA256 suffix requires public chaining state and block-aligned prefix length")
            length = int(self.label[65:])
            if length > 524288 or length % 64:
                raise ContractError("invalid SHA256 public prefix length")

    def public_descriptor(self):
        shared = isinstance(self.data, LocalShare)
        return dict(protocol=CRYPTO_PROTOCOL, session_id=self.session_id, sequence=self.sequence,
                    algorithm=self.algorithm, key_slot=self.key.slot, key_bytes=len(self.key.data),
                    data_kind="secret" if shared else "public", data_bytes=len(self.data.data),
                    data_slot=self.data.slot if shared else "", data_hex="" if shared else self.data.data.hex(),
                    label_hex=self.label.hex(), output_bytes=self.output_bytes, output=SHARE_ENCODING)

    @property
    def operation_id(self):
        return digest(self.public_descriptor())

    def validate_for(self, session, participant_id):
        session.cluster.participant(participant_id)
        if self.session_id != session.session_id or self.participant_id != participant_id:
            raise ContractError("crypto request belongs to another session or participant")
        return self


@dataclass(frozen=True)
class CryptoResult:
    operation_id: str
    participant_id: str
    share: bytes = field(repr=False)

    def validate_for(self, request):
        if (self.operation_id != request.operation_id or self.participant_id != request.participant_id
                or type(self.share) is not bytes or len(self.share) != request.output_bytes):
            raise ContractError("crypto result binding or share length mismatch")
        return self


@dataclass(frozen=True)
class PrivateCryptoRequest(CryptoRequest):
    """Explicit recipient, using the cluster's one-based participant index."""
    recipient_index: int = 0

    def __post_init__(self):
        super().__post_init__()
        if self.algorithm in (SMS_HTTP_REQUEST, BYTES_EQUAL):
            raise ContractError("application formatting/comparison must return shares")
        if type(self.recipient_index) is not int or not 1 <= self.recipient_index <= 64:
            raise ContractError("private output requires a recipient index in 1..64")

    def public_descriptor(self):
        value = super().public_descriptor()
        value["output"] = "private-party-{}/v1".format(self.recipient_index)
        return value

    def validate_for(self, session, participant_id):
        super().validate_for(session, participant_id)
        if self.recipient_index > session.cluster.party_count:
            raise ContractError("private output recipient is outside cluster")
        return self


@dataclass(frozen=True)
class PrivateCryptoResult:
    operation_id: str
    participant_id: str
    recipient_index: int
    value: bytes = field(repr=False)  # empty at every non-recipient

    def validate_for(self, request, session):
        size = request.output_bytes if session.cluster.participant(self.participant_id).index == request.recipient_index else 0
        if (self.operation_id != request.operation_id or self.participant_id != request.participant_id
                or self.recipient_index != request.recipient_index or type(self.value) is not bytes or len(self.value) != size):
            raise ContractError("private crypto result binding or recipient mismatch")
        return self


@dataclass(frozen=True)
class PublicEqualityRequest(CryptoRequest):
    """Open only the equality predicate; arbitrary public crypto outputs forbidden."""

    def __post_init__(self):
        super().__post_init__()
        if self.algorithm != BYTES_EQUAL:
            raise ContractError("public output is restricted to byte equality")

    def public_descriptor(self):
        value = super().public_descriptor()
        value["output"] = "public-equality/v1"
        return value


@dataclass(frozen=True)
class PublicEqualityResult:
    operation_id: str
    participant_id: str
    equal: bool

    @classmethod
    def parse(cls, operation, value):
        if value not in ("00"*16, "00"*15+"01"):
            raise ContractError("invalid public equality predicate")
        return cls(operation.operation_id, operation.participant_id, value.endswith("01"))


@dataclass(frozen=True)
class PrivateBatchRequest(CryptoRequest):
    """N HMACs with shared key/prefix work, output i disclosed only to party i."""

    def __post_init__(self):
        super().__post_init__()
        if self.algorithm != HMAC_SHA256_BATCH:
            raise ContractError("private batch requires HMAC batch algorithm")

    def public_descriptor(self):
        value = super().public_descriptor()
        value["output"] = "private-batch/v1"
        return value

    def validate_for(self, session, participant_id):
        super().validate_for(session, participant_id)
        if self.output_bytes != 32*session.cluster.party_count:
            raise ContractError("HMAC batch must have one output per participant")
        return self


@dataclass(frozen=True)
class PrivateBatchResult:
    operation_id: str
    participant_id: str
    value: bytes = field(repr=False)

    def validate_for(self, request):
        if (self.operation_id != request.operation_id or self.participant_id != request.participant_id
                or type(self.value) is not bytes or len(self.value) != 32):
            raise ContractError("invalid local private batch output")
        return self
