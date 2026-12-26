"""Public entry point shared by future SMS and Email adapters."""

from typing import Optional

from .backend import TLSBackend, TLSSession, UnavailableBackend
from .config import NodeConfig
from .contracts import SessionRequest
from .errors import ContractError


def open_session(request: SessionRequest, local: NodeConfig,
                 backend: Optional[TLSBackend] = None) -> TLSSession:
    """Validate local membership and capabilities before invoking a real backend.

    There is deliberately no ordinary-TLS, plaintext or simulated fallback.
    The application must authorize the target/task and distribute the SAME
    public request to all nodes before calling this function on each node.
    """
    if not isinstance(request, SessionRequest) or not isinstance(local, NodeConfig):
        raise ContractError("open_session requires SessionRequest and NodeConfig")
    local.validate_for(request.cluster)
    engine = backend if backend is not None else UnavailableBackend()
    engine.capabilities().validate_for(request)
    session = engine.open_session(request, local)
    if (not isinstance(session, TLSSession) or session.request != request
            or session.participant_id != local.participant_id):
        if isinstance(session, TLSSession):
            try:
                session.abort("session_binding_mismatch")
            except Exception:
                pass
        raise ContractError("backend returned a session with an invalid binding")
    return session
