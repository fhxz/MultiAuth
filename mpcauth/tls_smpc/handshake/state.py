"""Local validation through ServerHelloDone; never claims established TLS."""

from dataclasses import dataclass
from enum import Enum
import hashlib

from ..config import digest
from ..contracts import SessionRequest
from ..key_exchange import KeyExchangeRequest
from .codec import (ALERT, CERTIFICATE, SERVER_HELLO, SERVER_HELLO_DONE, SERVER_KEY_EXCHANGE,
                    HandshakeError, RecordDecoder, HandshakeDecoder, encode_records,
                    parse_certificate, parse_server_hello, parse_server_key_exchange)
from .policy import PROFILE, RECORD_PROFILE, client_hello, policy_digest, validate_server_hello
from .verification import ServerVerifier


class Phase(str, Enum):
    SERVER_HELLO = "expect_server_hello"
    CERTIFICATE = "expect_certificate"
    SERVER_KEY_EXCHANGE = "expect_server_key_exchange"
    SERVER_HELLO_DONE = "expect_server_hello_done"
    SERVER_VERIFIED = "server_flight_verified_locally"
    ABORTED = "aborted"


@dataclass(frozen=True)
class VerifiedServerFlight:
    session_id: str
    participant_id: str
    client_random: bytes
    server_random: bytes
    server_public_key: bytes
    transcript_digest: str
    certificate_digest: str
    trust_digest: str
    policy_digest: str

    def public_descriptor(self):
        return dict(schema="tls-smpc-verified-server-flight/v1", session_id=self.session_id,
            client_random=self.client_random.hex(), server_random=self.server_random.hex(),
            server_public_key=self.server_public_key.hex(), transcript_digest=self.transcript_digest,
            certificate_digest=self.certificate_digest, trust_digest=self.trust_digest,
            policy_digest=self.policy_digest, tls_session_available=False)

    @property
    def agreement_digest(self):
        """Future collective layer must agree on this, not a relay's boolean verdict."""
        return digest(self.public_descriptor())

    def key_exchange_request(self, sequence, context_id):
        return KeyExchangeRequest(self.session_id, self.participant_id, sequence, context_id,
                                  self.server_public_key, self.transcript_digest)


class HandshakeState:
    """Each node validates the SAME ClientHello and raw server records independently.

    Constructing this object prepares ClientHello but opens no connection. The
    caller must transmit those exact bytes and agree on them with all peers.
    """
    def __init__(self, session, participant_id, client_random, verifier):
        if not isinstance(session, SessionRequest) or session.target.tls_profile not in (PROFILE, RECORD_PROFILE):
            raise HandshakeError("unsupported handshake session or TLS profile")
        session.cluster.participant(participant_id)
        if not isinstance(verifier, ServerVerifier):
            raise HandshakeError("explicit gateway ServerVerifier required")
        self._session, self._participant_id, self._verifier = session, participant_id, verifier
        self._client_random = client_random
        self._client_hello = client_hello(session.target.server_name, client_random, session.target.tls_profile)
        self._transcript = bytearray(self.client_hello)
        self._phase = Phase.SERVER_HELLO
        self._records, self._messages = RecordDecoder(), HandshakeDecoder()
        self._hello = self._chain = self._key = self._exchange = None

    @property
    def session(self):
        return self._session

    @property
    def participant_id(self):
        return self._participant_id

    @property
    def verifier(self):
        return self._verifier

    @property
    def client_random(self):
        return self._client_random

    @property
    def client_hello(self):
        return self._client_hello

    @property
    def phase(self):
        return self._phase

    @property
    def transcript(self):
        """Exact handshake messages including 4-byte headers; excludes TLS records."""
        return bytes(self._transcript)

    @property
    def transcript_digest(self):
        return hashlib.sha256(self._transcript).hexdigest()

    def client_records(self):
        return encode_records(self.client_hello)

    def abort(self):
        self._phase = Phase.ABORTED
        self._records.buffer.clear()
        self._messages.buffer.clear()
        self._key = self._exchange = None

    def feed(self, data):
        """Consume TCP chunks containing plaintext server records. Never returns TLS success."""
        if self.phase == Phase.ABORTED:
            raise HandshakeError("handshake already aborted")
        try:
            if self.phase == Phase.SERVER_VERIFIED and data:
                raise HandshakeError("unexpected data after ServerHelloDone")
            for record in self._records.feed(data):
                if record.content_type == ALERT:
                    raise HandshakeError("server sent an alert before handshake completion")
                for message in self._messages.feed(record.payload):
                    self._accept(message)
        except Exception:
            self.abort()
            raise

    def _accept(self, message):
        expected = {Phase.SERVER_HELLO: SERVER_HELLO, Phase.CERTIFICATE: CERTIFICATE,
                    Phase.SERVER_KEY_EXCHANGE: SERVER_KEY_EXCHANGE, Phase.SERVER_HELLO_DONE: SERVER_HELLO_DONE}
        if message.kind != expected.get(self.phase):
            raise HandshakeError("unexpected or repeated handshake message")
        if self.phase == Phase.SERVER_HELLO:
            self._hello = validate_server_hello(parse_server_hello(message.body), self.session.target.tls_profile)
            self._phase = Phase.CERTIFICATE
        elif self.phase == Phase.CERTIFICATE:
            self._chain = parse_certificate(message.body)
            self._key = self.verifier.verify_chain(self._chain, self.session.target.server_name)
            self._phase = Phase.SERVER_KEY_EXCHANGE
        elif self.phase == Phase.SERVER_KEY_EXCHANGE:
            self._exchange = parse_server_key_exchange(message.body)
            self.verifier.verify_signature(self._key, self._exchange, self.client_random, self._hello.random)
            self._phase = Phase.SERVER_HELLO_DONE
        else:
            if message.body:
                raise HandshakeError("ServerHelloDone must have an empty body")
            self._phase = Phase.SERVER_VERIFIED
        self._transcript.extend(message.raw)

    def verified_server(self):
        """Return a LOCAL verification result, not a collective agreement certificate."""
        if (self.phase != Phase.SERVER_VERIFIED or self._records.buffer or self._messages.buffer):
            self.abort()
            raise HandshakeError("incomplete server flight or trailing partial message")
        return VerifiedServerFlight(self.session.session_id, self.participant_id, self.client_random,
            self._hello.random, self._exchange.public_key, self.transcript_digest,
            hashlib.sha256(self._chain[0]).hexdigest(), self.verifier.trust_digest, policy_digest(self.session.target.tls_profile))

    def end_of_stream(self):
        self.abort()
        raise HandshakeError("connection closed before TLS handshake completion")
