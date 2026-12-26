"""Secret challenge shares and recipient-only HMAC responses for one SMS round.

No API reconstructs the challenge. Each node supplies a fresh 256-bit XOR share;
the existing EMP circuit combines shares only inside MPC.
"""

from dataclasses import dataclass, field
import secrets
import threading

from tls_smpc.config import digest, fields, identifier
from tls_smpc.contracts import LocalShare, PublicBytes, SessionRequest, hex_digest
from tls_smpc.coordination.protocol import Deadline
from tls_smpc.coordination.transport import ControlMesh
from tls_smpc.crypto import HMAC_SHA256, HMAC_SHA256_BATCH, PrivateCryptoRequest, PrivateBatchRequest
from tls_smpc.crypto_backend import NativeCryptoBackend
from tls_smpc.native_backend import default_binary

SCHEMA = "sms-challenge-round/v1"
CHALLENGE_BYTES = RESPONSE_BYTES = 32
DOMAIN = b"mpcauth/sms/response/v1\x00"


@dataclass(frozen=True)
class ChallengeRound:
    deployment_digest: str
    username: str
    enrollment_id: str
    credential_id: str
    round_id: str

    def __post_init__(self):
        for name in ("deployment_digest", "enrollment_id", "round_id"):
            hex_digest(getattr(self, name), name)
        for name in ("username", "credential_id"):
            identifier(getattr(self, name), name)

    @classmethod
    def for_profile(cls, deployment, profile, round_id):
        if profile.deployment_digest != deployment.binding or profile.credential_id != deployment.credential_id:
            raise ValueError("challenge profile differs from deployment")
        return cls(deployment.binding, profile.username, profile.enrollment_id, profile.credential_id, round_id)

    def to_dict(self):
        return dict(schema=SCHEMA, **{name: getattr(self, name) for name in self.__dataclass_fields__})

    @classmethod
    def from_dict(cls, value):
        fields(value, ("schema", *cls.__dataclass_fields__), "challenge round")
        if value["schema"] != SCHEMA:
            raise ValueError("unsupported challenge round schema")
        return cls(**{name: value[name] for name in cls.__dataclass_fields__})

    def session(self, deployment):
        if self.deployment_digest != deployment.binding or self.credential_id != deployment.credential_id:
            raise ValueError("challenge round belongs to another deployment")
        return SessionRequest(deployment.cluster, "sms-challenge", digest(self.to_dict()), self.round_id,
                              deployment.target, deployment.timeout_seconds)

    def public_summary(self, deployment):
        return dict(round=self.to_dict(), session_id=self.session(deployment).session_id,
            participants=[p.id for p in deployment.cluster.participants], state="awaiting_response",
            challenge_bytes=CHALLENGE_BYTES, response_bytes=RESPONSE_BYTES, response_algorithm=HMAC_SHA256,
            challenge_opened=False, sms_sent=False)


def response_message(session, recipient_index):
    if type(recipient_index) is not int or not 1 <= recipient_index <= session.cluster.party_count:
        raise ValueError("invalid SMS response recipient")
    return DOMAIN + bytes.fromhex(session.session_id) + recipient_index.to_bytes(4, "big")


def preparation_summary(deployment, round_):
    return dict(round=round_.to_dict(), session_id=round_.session(deployment).session_id,
        state="preprocessing_ready", scope="challenge-hmac-only", private_inputs_supplied=False,
        tls_preprocessing_implemented=False, mascot_preprocessing_implemented=False)


def batch_operation(session, participant_id, contribution):
    messages = [response_message(session, p.index) for p in session.cluster.participants]
    return PrivateBatchRequest(session.session_id, participant_id, 0, HMAC_SHA256_BATCH,
        LocalShare("sms-challenge", contribution), PublicBytes(b"".join(messages)),
        str(len(messages[0])).encode("ascii"), 32*session.cluster.party_count)


class ChallengePreprocessing:
    """One bounded, exact-round batch retained by a node between RPCs."""
    def __init__(self, bundle, round_, combined=False):
        self.bundle, self.round = bundle, round_
        self.combined = combined
        self.handles = []
        self.lock = threading.Lock()
        self.cancelled = False

    def prepare(self):
        from tls_smpc.preprocessing import PreparedCrypto
        session = self.round.session(self.bundle.deployment)
        if self.combined:
            handle = PreparedCrypto.prepare(session, self.bundle.local, self.bundle.emp,
                batch_operation(session, self.bundle.local.participant_id, bytes(CHALLENGE_BYTES)))
            with self.lock:
                if self.cancelled:
                    handle.close()
                    raise ValueError("challenge preparation cancelled")
                self.handles.append(handle)
            return preparation_summary(self.bundle.deployment, self.round)
        for participant in session.cluster.participants:
            template = PrivateCryptoRequest(session.session_id, self.bundle.local.participant_id, participant.index-1,
                HMAC_SHA256, LocalShare("sms-challenge", bytes(32)), PublicBytes(response_message(session, participant.index)),
                recipient_index=participant.index)
            with self.lock:
                if self.cancelled:
                    raise ValueError("challenge preparation cancelled")
            handle = PreparedCrypto.prepare(session, self.bundle.local, self.bundle.emp, template)
            with self.lock:
                if self.cancelled:
                    handle.close()
                    raise ValueError("challenge preparation cancelled")
                self.handles.append(handle)
        return preparation_summary(self.bundle.deployment, self.round)

    def cancel(self):
        with self.lock:
            self.cancelled = True
            for handle in self.handles:
                handle.close()


@dataclass(frozen=True)
class LocalChallenge:
    round: ChallengeRound
    participant_id: str
    challenge_share: bytes = field(repr=False)
    expected_response: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.round, ChallengeRound):
            raise ValueError("invalid challenge round")
        identifier(self.participant_id, "participant_id")
        for value in (self.challenge_share, self.expected_response):
            if type(value) is not bytes or len(value) != 32:
                raise ValueError("invalid local challenge secret length")


class ChallengeBackend:
    """One local participant. Ordinary control messages contain only public digests."""
    def __init__(self, bundle, prepared=None, combined=False):
        self.bundle = bundle
        self.crypto = NativeCryptoBackend(default_binary(bundle.deployment.cluster.party_count))
        if prepared is not None and len(prepared) != (1 if combined else bundle.deployment.cluster.party_count):
            raise ValueError("prepared challenge requires one operation per recipient")
        self.prepared = prepared
        self.combined = combined
        self.cancelled = threading.Event()
        self.lock = threading.Lock()
        self.mesh = None
        self.used = False

    def cancel(self):
        self.cancelled.set()
        self.crypto.cancel()
        if self.prepared is not None:
            for handle in self.prepared:
                handle.close()
        with self.lock:
            if self.mesh is not None:
                self.mesh.close()

    def prepare(self, profile, round_id, persist):
        """persist receives only this node's secrets, before the all-N stored barrier."""
        with self.lock:
            if self.used or self.cancelled.is_set():
                raise ValueError("challenge backend is single-use")
            self.used = True
        round_ = ChallengeRound.for_profile(self.bundle.deployment, profile, round_id)
        session = round_.session(self.bundle.deployment)
        local = self.bundle.local
        own = session.cluster.participant(local.participant_id).index
        # Fresh independent contribution; never hash/reveal it on the control mesh.
        contribution = secrets.token_bytes(CHALLENGE_BYTES)
        expected = None
        try:
            with self.lock:
                if self.cancelled.is_set():
                    raise ValueError("challenge cancelled")
                self.mesh = ControlMesh(session, local, Deadline(session.timeout_seconds, self.cancelled))
            self.mesh.open()
            self.mesh.agree("sms-challenge-input", round_.public_summary(self.bundle.deployment))
            if self.combined:
                operation = batch_operation(session, local.participant_id, contribution)
                result = (self.crypto.compute(session, local, self.bundle.emp, operation) if self.prepared is None
                          else self.prepared[0].consume(operation))
                expected = result.value
                self.mesh.agree("sms-challenge-output", dict(operation_id=operation.operation_id))
            for recipient in (() if self.combined else session.cluster.participants):
                self.mesh.deadline.remaining()
                operation = PrivateCryptoRequest(session.session_id, local.participant_id, recipient.index-1,
                    HMAC_SHA256, LocalShare("sms-challenge", contribution),
                    PublicBytes(response_message(session, recipient.index)), recipient_index=recipient.index)
                result = (self.crypto.compute(session, local, self.bundle.emp, operation) if self.prepared is None
                          else self.prepared[recipient.index-1].consume(operation))
                if recipient.index == own:
                    expected = result.value
                elif result.value:
                    raise ValueError("non-recipient received a private response")
                self.mesh.agree("sms-challenge-output", dict(operation_id=operation.operation_id))
            private = LocalChallenge(round_, local.participant_id, contribution, expected)
            persist(private)
            self.mesh.agree("sms-challenge-stored", round_.public_summary(self.bundle.deployment))
            self.mesh.deadline.remaining()
            return round_.public_summary(self.bundle.deployment)
        finally:
            self.cancel()
