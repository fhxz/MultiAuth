"""TLS 1.2 EMS contracts for the fixed ECDHE/AES-128-GCM profile.

The transcript is public. Premaster, master secret, keys and fixed IVs remain
local XOR shares. This module neither opens shares nor establishes TLS.
"""

from dataclasses import dataclass, field
import hashlib

from .config import digest
from .contracts import LocalShare, PublicBytes, hex_digest
from .crypto import CryptoRequest, TLS12_PRF_SHA256
from .errors import ContractError
from .handshake.codec import (CLIENT_HELLO, SERVER_HELLO, CERTIFICATE,
    SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE, MAX_FLIGHT, HandshakeDecoder,
    encode_client_key_exchange, parse_server_hello)
from .handshake.policy import PROFILE, RECORD_PROFILE, client_hello, policy_digest, validate_server_hello
from .handshake.state import VerifiedServerFlight
from .key_exchange import KeyExchangeResult

PROTOCOL = "tls-smpc-key-schedule/v1"


@dataclass(frozen=True)
class KeyScheduleRequest:
    verified: VerifiedServerFlight
    exchange: KeyExchangeResult = field(repr=False)
    transcript: bytes = field(repr=False)  # ClientHello through ServerHelloDone
    context_id: str
    preparation_digest: str

    def __post_init__(self):
        if not isinstance(self.verified, VerifiedServerFlight) or not isinstance(self.exchange, KeyExchangeResult):
            raise ContractError("key schedule requires verified server flight and ECDHE result")
        hex_digest(self.context_id, "context_id")
        hex_digest(self.preparation_digest, "preparation_digest")
        v = self.verified
        if v.policy_digest not in (policy_digest(), policy_digest(RECORD_PROFILE)):
            raise ContractError("key schedule policy mismatch")
        if any(type(x) is not bytes or len(x) != 32 for x in (v.client_random, v.server_random)):
            raise ContractError("key schedule randoms must be 32 bytes")
        self.exchange.validate_for(v.key_exchange_request(0, self.context_id))
        if (type(self.transcript) is not bytes or not 1 <= len(self.transcript) <= MAX_FLIGHT
                or hashlib.sha256(self.transcript).hexdigest() != v.transcript_digest):
            raise ContractError("key schedule transcript differs from verified flight")
        decoder = HandshakeDecoder()
        messages = decoder.feed(self.transcript)
        if decoder.buffer or [m.kind for m in messages] != [CLIENT_HELLO, SERVER_HELLO,
                CERTIFICATE, SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE] or messages[-1].body:
            raise ContractError("key schedule requires exactly the initial handshake flight")
        hello = validate_server_hello(parse_server_hello(messages[1].body), self.profile)
        if hello.random != v.server_random:
            raise ContractError("server random differs from transcript")

    @property
    def profile(self):
        return RECORD_PROFILE if self.verified.policy_digest == policy_digest(RECORD_PROFILE) else PROFILE

    @property
    def client_key_exchange(self):
        return encode_client_key_exchange(self.exchange.client_public_key)

    @property
    def ems_transcript(self):
        return self.transcript + self.client_key_exchange

    @property
    def session_hash(self):
        return hashlib.sha256(self.ems_transcript).digest()

    def validate_for(self, session, participant_id):
        v = self.verified
        session.cluster.participant(participant_id)
        if (v.session_id != session.session_id or v.participant_id != participant_id
                or session.target.tls_profile != self.profile or session.target.connection_mode != "direct_tls"):
            raise ContractError("key schedule session, node or profile mismatch")
        decoder = HandshakeDecoder()
        if decoder.feed(self.transcript)[0].raw != client_hello(session.target.server_name, v.client_random, self.profile):
            raise ContractError("ClientHello differs from session and agreed random")
        return self

    def public_descriptor(self):
        return dict(protocol=PROTOCOL, session_id=self.verified.session_id,
            context_id=self.context_id, preparation_digest=self.preparation_digest,
            server_agreement=self.verified.agreement_digest,
            ecdhe_operation=self.exchange.operation_id,
            client_key_exchange=self.client_key_exchange.hex(), session_hash=self.session_hash.hex(),
            profile=self.profile, master_bytes=48, key_block_bytes=40,
            output="local-xor-shares", tls_session_available=False)

    @property
    def operation_id(self):
        return digest(self.public_descriptor())

    def master_request(self):
        return CryptoRequest(self.verified.session_id, self.verified.participant_id, 0,
            TLS12_PRF_SHA256, self.exchange.as_local_share(), PublicBytes(self.session_hash),
            b"extended master secret", 48)

    def expansion_request(self, master_share):
        if type(master_share) is not bytes or len(master_share) != 48:
            raise ContractError("master secret must be a 48-byte local share")
        return CryptoRequest(self.verified.session_id, self.verified.participant_id, 1,
            TLS12_PRF_SHA256, LocalShare("tls12-master-secret", master_share),
            PublicBytes(self.verified.server_random + self.verified.client_random), b"key expansion", 40)


@dataclass(frozen=True)
class KeyScheduleResult:
    operation_id: str
    participant_id: str
    session_hash: bytes
    master_secret: LocalShare = field(repr=False)
    client_write_key: LocalShare = field(repr=False)
    server_write_key: LocalShare = field(repr=False)
    client_write_iv: LocalShare = field(repr=False)
    server_write_iv: LocalShare = field(repr=False)

    @classmethod
    def from_shares(cls, request, master, key_block):
        if type(master) is not bytes or len(master) != 48 or type(key_block) is not bytes or len(key_block) != 40:
            raise ContractError("invalid local master secret or AES-GCM key block length")
        return cls(request.operation_id, request.verified.participant_id, request.session_hash,
            LocalShare("tls12-master-secret", master),
            LocalShare("tls12-client-write-key", key_block[:16]),
            LocalShare("tls12-server-write-key", key_block[16:32]),
            LocalShare("tls12-client-write-iv", key_block[32:36]),
            LocalShare("tls12-server-write-iv", key_block[36:40])).validate_for(request)

    def validate_for(self, request):
        if (self.operation_id != request.operation_id or self.participant_id != request.verified.participant_id
                or self.session_hash != request.session_hash):
            raise ContractError("key schedule result binding mismatch")
        for name, size in (("master_secret", 48), ("client_write_key", 16), ("server_write_key", 16),
                           ("client_write_iv", 4), ("server_write_iv", 4)):
            value = getattr(self, name)
            if (not isinstance(value, LocalShare) or len(value.data) != size
                    or value.slot != "tls12-" + name.replace("_", "-")):
                raise ContractError("invalid key schedule output slot or length")
        return self

    def public_summary(self):
        return dict(protocol=PROTOCOL, status="keys_ready", operation_id=self.operation_id,
            participant_id=self.participant_id, session_hash=self.session_hash.hex(),
            tls_session_available=False)
