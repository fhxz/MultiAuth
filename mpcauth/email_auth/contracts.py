"""Public round bindings and node-local inputs. No authentication is executed."""

from dataclasses import dataclass, field

from tls_smpc.config import digest, identifier
from tls_smpc.contracts import LocalShare, SessionRequest, hex_digest
from tls_smpc.errors import ContractError
from .config import ADDRESS_ENCODING, Deployment, RESPONSE_BYTES

ROUND_SCHEMA = "email-auth-round/v1"
ADDRESS_SLOT = "email-address"


def deployment_binding(deployment, binding):
    if not isinstance(deployment, Deployment) or deployment.binding != binding:
        raise ContractError("email request belongs to another deployment")


@dataclass(frozen=True)
class InitializationRequest:
    deployment_digest: str
    epoch: str

    def __post_init__(self):
        hex_digest(self.deployment_digest, "deployment_digest")
        hex_digest(self.epoch, "epoch")

    def session(self, deployment, phase="initialize"):
        deployment_binding(deployment, self.deployment_digest)
        if phase not in ("initialize", "connect"):
            raise ContractError("invalid email initialization phase")
        task = dict(schema="email-auth-initialization/v1", deployment_digest=self.deployment_digest,
                    epoch=self.epoch, phase=phase)
        return SessionRequest(deployment.cluster, "email-" + phase, digest(task), self.epoch,
                              deployment.target, deployment.timeout_seconds)


@dataclass(frozen=True)
class EmailRound:
    deployment_digest: str
    username: str
    enrollment_id: str
    round_id: str
    purpose: str

    def __post_init__(self):
        for name in ("deployment_digest", "enrollment_id", "round_id"):
            hex_digest(getattr(self, name), name)
        identifier(self.username, "username")
        if self.purpose not in ("registration", "authentication"):
            raise ContractError("invalid email round purpose")

    def public_descriptor(self):
        return dict(schema=ROUND_SCHEMA, deployment_digest=self.deployment_digest, username=self.username,
                    enrollment_id=self.enrollment_id, round_id=self.round_id, purpose=self.purpose)

    def session(self, deployment, phase="challenge"):
        deployment_binding(deployment, self.deployment_digest)
        if phase not in ("challenge", "format", "smtp", "verify"):
            raise ContractError("invalid email round phase")
        task = dict(round=self.public_descriptor(), phase=phase)
        return SessionRequest(deployment.cluster, "email-" + phase, digest(task), self.round_id,
                              deployment.target, deployment.timeout_seconds)


@dataclass(frozen=True)
class LocalProfile:
    """One participant's one address share; no list of other participants' shares.

    The state is data, not evidence of a completed confirmation. Only a future
    backend may transition its in-memory profile after successful verification.
    """

    deployment_digest: str
    participant_id: str
    username: str
    enrollment_id: str
    address: LocalShare = field(repr=False)
    state: str = "pending_registration"

    def __post_init__(self):
        hex_digest(self.deployment_digest, "deployment_digest")
        hex_digest(self.enrollment_id, "enrollment_id")
        identifier(self.participant_id, "participant_id")
        identifier(self.username, "username")
        if not isinstance(self.address, LocalShare) or self.address.slot != ADDRESS_SLOT:
            raise ContractError("profile requires this node's email-address share")
        if self.state not in ("pending_registration", "registered"):
            raise ContractError("invalid email profile state")

    def validate_for(self, deployment, participant_id):
        deployment_binding(deployment, self.deployment_digest)
        deployment.cluster.participant(participant_id)
        if self.participant_id != participant_id or len(self.address.data) != deployment.mail.address_bytes:
            raise ContractError("email profile participant or share length mismatch")
        return self

    def validate_round(self, deployment, participant_id, round_):
        self.validate_for(deployment, participant_id)
        round_.session(deployment)
        expected_state = "pending_registration" if round_.purpose == "registration" else "registered"
        if (round_.username != self.username or round_.enrollment_id != self.enrollment_id
                or self.state != expected_state):
            raise ContractError("email round differs from the local profile")
        return self

    def public_summary(self):
        return dict(deployment_digest=self.deployment_digest, participant_id=self.participant_id,
                    username=self.username, enrollment_id=self.enrollment_id, state=self.state,
                    address_share=self.address.public_descriptor(), address_encoding=ADDRESS_ENCODING)


@dataclass(frozen=True)
class ClientResponse:
    round: EmailRound
    participant_id: str
    value: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.round, EmailRound):
            raise ContractError("response requires an email round")
        identifier(self.participant_id, "participant_id")
        if type(self.value) is not bytes or len(self.value) != RESPONSE_BYTES:
            raise ContractError("response must be exactly 32 bytes, not the email challenge")

    def validate_for(self, deployment, participant_id):
        self.round.session(deployment, "verify")
        deployment.cluster.participant(participant_id)
        if self.participant_id != participant_id:
            raise ContractError("email response belongs to another participant")
        return self
