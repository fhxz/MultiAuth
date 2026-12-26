"""Immutable local-share inputs and public session/operation bindings.

This module performs no secret sharing, reconstruction, networking or TLS.
Byte strings use bytewise XOR sharing, not EMP authenticated-share serialization.
"""

import base64
from dataclasses import dataclass, field
import math
import re
from typing import Tuple, Union

from .config import ClusterConfig, digest, dns_name, fields, identifier, ipv4, port
from .errors import ConfigurationError, ContractError

API_VERSION = "tls-smpc-api/v1"
SHARE_ENCODING = "xor-bytes/v1"
CONNECTION_MODES = ("direct_tls", "smtp_starttls")
MAX_MESSAGE_BYTES = 1024 * 1024


def hex_digest(value, name):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ContractError(name + " must contain 64 lowercase hexadecimal characters")
    return value


def bounded_size(value, name, minimum=1):
    if type(value) is not int or not minimum <= value <= MAX_MESSAGE_BYTES:
        raise ContractError("{} must be an integer in {}..{}".format(name, minimum, MAX_MESSAGE_BYTES))
    return value


def sequence_number(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ContractError("sequence must be a nonnegative 63-bit integer")


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    server_name: str
    connection_mode: str
    tls_profile: str

    def __post_init__(self):
        try:
            ipv4(self.host, "target.host")
        except ConfigurationError:
            dns_name(self.host, "target.host")
        port(self.port, "target.port")
        dns_name(self.server_name, "target.server_name")
        if self.connection_mode not in CONNECTION_MODES:
            raise ConfigurationError("unsupported connection_mode")
        # A profile is a backend-advertised immutable policy identifier, not a
        # user-supplied cipher string or a request to use any available TLS.
        identifier(self.tls_profile, "tls_profile")

    def to_dict(self):
        return {key: getattr(self, key) for key in self.__dataclass_fields__}

    @classmethod
    def from_dict(cls, value):
        fields(value, cls.__dataclass_fields__, "target")
        return cls(**value)


@dataclass(frozen=True)
class SessionRequest:
    cluster: ClusterConfig
    application: str
    task_id: str
    nonce: str
    target: Target
    timeout_seconds: float = 120

    def __post_init__(self):
        if not isinstance(self.cluster, ClusterConfig) or not isinstance(self.target, Target):
            raise ContractError("session requires validated cluster and target objects")
        identifier(self.application, "application")
        hex_digest(self.task_id, "task_id")
        hex_digest(self.nonce, "nonce")
        if (type(self.timeout_seconds) not in (int, float) or not 0 < self.timeout_seconds <= 3600
                or not math.isfinite(self.timeout_seconds)):
            raise ContractError("timeout_seconds must be finite and in (0, 3600]")
        # Canonicalize 120 and 120.0 to the same binding.
        object.__setattr__(self, "timeout_seconds", float(self.timeout_seconds))

    def to_dict(self):
        return dict(api=API_VERSION, cluster=self.cluster.to_dict(), application=self.application,
                    task_id=self.task_id, nonce=self.nonce, target=self.target.to_dict(),
                    timeout_seconds=self.timeout_seconds)

    @property
    def session_id(self):
        return digest(self.to_dict())


@dataclass(frozen=True)
class PublicBytes:
    """Identical public bytes supplied by every participant."""

    data: bytes

    def __post_init__(self):
        if type(self.data) is not bytes:
            raise ContractError("public data must be bytes")
        bounded_size(len(self.data), "public data length")

    def public_descriptor(self):
        return dict(kind="public", data_b64=base64.b64encode(self.data).decode("ascii"))


@dataclass(frozen=True)
class LocalShare:
    """Exactly this participant's XOR share of a named byte-string slot."""

    slot: str
    data: bytes = field(repr=False)

    def __post_init__(self):
        identifier(self.slot, "slot")
        if type(self.data) is not bytes:
            raise ContractError("local share must be bytes")
        bounded_size(len(self.data), "local share length")

    def public_descriptor(self):
        return dict(kind="secret", slot=self.slot, length=len(self.data), encoding=SHARE_ENCODING)


@dataclass(frozen=True)
class WriteRequest:
    session_id: str
    participant_id: str
    sequence: int
    parts: Tuple[Union[PublicBytes, LocalShare], ...]

    def __post_init__(self):
        hex_digest(self.session_id, "session_id")
        identifier(self.participant_id, "participant_id")
        sequence_number(self.sequence)
        if type(self.parts) is not tuple or not self.parts:
            raise ContractError("parts must be a nonempty tuple")
        slots, size = set(), 0
        for part in self.parts:
            if not isinstance(part, (PublicBytes, LocalShare)):
                raise ContractError("write parts must contain only PublicBytes or LocalShare")
            if isinstance(part, LocalShare):
                if part.slot in slots:
                    raise ContractError("secret slot names must be unique within a write")
                slots.add(part.slot)
            size += len(part.data)
        bounded_size(size, "message length")

    @property
    def byte_length(self):
        return sum(len(part.data) for part in self.parts)

    def public_descriptor(self):
        # No participant_id: all nodes must agree on this same descriptor.
        return dict(api=API_VERSION, operation="write", session_id=self.session_id,
                    sequence=self.sequence, parts=[p.public_descriptor() for p in self.parts])

    @property
    def operation_id(self):
        return digest(self.public_descriptor())

    def validate_for(self, session, participant_id):
        session.cluster.participant(participant_id)
        if self.session_id != session.session_id or self.participant_id != participant_id:
            raise ContractError("write belongs to another session or participant")
        return self


@dataclass(frozen=True)
class ReadRequest:
    """One bounded stream read; returns ONLY a local XOR share in v1.

    Actual response length and EOF are public metadata. SMTP/HTTP framing and
    secret response parsing belong to future application adapters/circuits.
    """

    session_id: str
    sequence: int
    max_bytes: int = 16384

    def __post_init__(self):
        hex_digest(self.session_id, "session_id")
        sequence_number(self.sequence)
        bounded_size(self.max_bytes, "max_bytes")

    def public_descriptor(self):
        return dict(api=API_VERSION, operation="read", session_id=self.session_id,
                    sequence=self.sequence, max_bytes=self.max_bytes, output=SHARE_ENCODING)

    @property
    def operation_id(self):
        return digest(self.public_descriptor())

    def validate_for(self, session):
        if self.session_id != session.session_id:
            raise ContractError("read belongs to another session")
        return self


@dataclass(frozen=True)
class WriteReceipt:
    """Backend success after protocol checks, not an SMS delivery receipt."""

    operation_id: str
    bytes_sent: int

    def validate_for(self, request):
        if (self.operation_id != request.operation_id or type(self.bytes_sent) is not int
                or self.bytes_sent != request.byte_length):
            raise ContractError("invalid write receipt binding/length")
        return self


@dataclass(frozen=True)
class ReadResult:
    operation_id: str
    participant_id: str
    share: bytes = field(repr=False)
    eof: bool = False

    def validate_for(self, request, participant_id):
        if (self.operation_id != request.operation_id or self.participant_id != participant_id
                or type(self.share) is not bytes or len(self.share) > request.max_bytes
                or type(self.eof) is not bool or (not self.share and not self.eof)):
            raise ContractError("invalid read result binding/length/EOF")
        return self
