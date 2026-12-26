"""Collective TLS contracts; session_backend provides the experimental implementation."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Tuple

from .config import NodeConfig, identifier
from .contracts import (API_VERSION, CONNECTION_MODES, SessionRequest, WriteRequest,
                        WriteReceipt, ReadRequest, ReadResult)
from .errors import BackendUnavailableError, ConfigurationError


@dataclass(frozen=True)
class BackendCapabilities:
    backend_id: str
    party_counts: Tuple[int, ...]
    tls_profiles: Tuple[str, ...]
    connection_modes: Tuple[str, ...]
    api_version: str = API_VERSION

    def __post_init__(self):
        identifier(self.backend_id, "backend_id")
        for name in ("party_counts", "tls_profiles", "connection_modes"):
            value = getattr(self, name)
            if type(value) is not tuple or not value:
                raise ConfigurationError(name + " must be a nonempty tuple")
        if any(type(n) is not int or n < 2 for n in self.party_counts):
            raise ConfigurationError("backend party_counts must contain integers >= 2")
        for profile in self.tls_profiles:
            identifier(profile, "tls_profile")
        if any(mode not in CONNECTION_MODES for mode in self.connection_modes):
            raise ConfigurationError("unsupported backend connection mode")

    def validate_for(self, request):
        if self.api_version != API_VERSION:
            raise ConfigurationError("backend API version mismatch")
        if request.cluster.party_count not in self.party_counts:
            raise ConfigurationError("backend does not support N={}; build/select a matching backend".format(
                request.cluster.party_count))
        if request.target.tls_profile not in self.tls_profiles:
            raise ConfigurationError("backend does not support the requested TLS profile")
        if request.target.connection_mode not in self.connection_modes:
            raise ConfigurationError("backend does not support the requested connection mode")


class TLSSession(ABC):
    """One local participant's established collective TLS session.

    Implementations MUST enforce the lifecycle, sequence, output validation and
    collective integrity rules in README.md. No raw socket or TLS key is exposed.
    """

    @property
    @abstractmethod
    def request(self) -> SessionRequest:
        raise NotImplementedError

    @property
    @abstractmethod
    def participant_id(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def write(self, request: WriteRequest) -> WriteReceipt:
        raise NotImplementedError

    @abstractmethod
    def read(self, request: ReadRequest) -> ReadResult:
        raise NotImplementedError

    @abstractmethod
    def close(self) -> None:
        """Close cleanly; idempotent, and never an authentication verdict."""
        raise NotImplementedError

    @abstractmethod
    def abort(self, reason_code: str) -> None:
        """Best-effort cleanup; permanently invalidate this session."""
        raise NotImplementedError


class TLSBackend(ABC):
    @abstractmethod
    def capabilities(self) -> BackendCapabilities:
        """Describe the actual binary, including its compiled participant count."""
        raise NotImplementedError

    @abstractmethod
    def open_session(self, request: SessionRequest, local: NodeConfig) -> TLSSession:
        """Return only after peer authentication and collective handshake checks."""
        raise NotImplementedError


class UnavailableBackend(TLSBackend):
    def capabilities(self):
        raise BackendUnavailableError("no TLS backend configured; explicitly select CollectiveTLSBackend")

    def open_session(self, request, local):
        raise BackendUnavailableError("no TLS backend configured; no network connection was opened")
