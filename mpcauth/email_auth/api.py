"""Future finite-worker lifecycle, with an explicit unavailable implementation."""

from abc import ABC, abstractmethod
from typing import Optional

from tls_smpc.errors import BackendUnavailableError
from .contracts import ClientResponse, EmailRound, InitializationRequest, LocalProfile


def capabilities():
    return dict(schema="email-auth-capabilities/v1", implementation_stage=1,
                configuration_available=True, configuration_party_range=[2, 16],
                smtp_receiver_available=False, collective_starttls_available=False,
                preprocessing_available=False, registration_available=False,
                authentication_available=False, runnable_party_counts=[])


class EmailBackend(ABC):
    """One node, configured with its own NodeBundle by the future implementation.

    Return public status/measurement dictionaries only. A successful SMTP
    delivery is not authentication. Verification must burn the round before
    processing the response and confirm registration only on collective success.
    """

    @abstractmethod
    def initialize(self, request: InitializationRequest) -> dict:
        """Create node-local runtime resources for a fresh experiment epoch."""
        raise NotImplementedError

    @abstractmethod
    def connect(self, request: InitializationRequest) -> dict:
        """Establish STARTTLS and complete post-TLS SMTP negotiation."""
        raise NotImplementedError

    @abstractmethod
    def prepare(self, round_: EmailRound) -> dict:
        """Generate fresh consumable materials before the challenge exists."""
        raise NotImplementedError

    @abstractmethod
    def begin(self, round_: EmailRound, enrollment: Optional[LocalProfile] = None) -> dict:
        """Generate the challenge and deliver one email; enrollment is node-local."""
        raise NotImplementedError

    @abstractmethod
    def verify(self, response: ClientResponse) -> dict:
        """Verify this node's response and return the collective decision."""
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        """Discard remaining state, without producing an authentication result."""
        raise NotImplementedError


class UnavailableEmailBackend(EmailBackend):
    """No fake readiness, success response, SMTP fallback, or network access."""

    @staticmethod
    def _unavailable():
        raise BackendUnavailableError("email step 1 defines contracts only; no Email backend is implemented")

    def initialize(self, request):
        self._unavailable()

    def connect(self, request):
        self._unavailable()

    def prepare(self, round_):
        self._unavailable()

    def begin(self, round_, enrollment=None):
        self._unavailable()

    def verify(self, response):
        self._unavailable()

    def close(self):
        pass
