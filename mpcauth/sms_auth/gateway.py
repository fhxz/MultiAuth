"""Bridge to the common TLS-in-SMPC interface; no plaintext reconstruction."""

import time
from tls_smpc.api import open_session
from tls_smpc.config import digest
from tls_smpc.contracts import PublicBytes, ReadRequest, SessionRequest, WriteRequest
from tls_smpc.session_backend import CollectiveTLSBackend


def session_request(deployment, profile, round_id):
    task = digest(dict(purpose="sms-gateway-probe/v1", deployment=deployment.binding,
        username=profile.username, enrollment=profile.enrollment_id, credential=profile.credential_id))
    return SessionRequest(deployment.cluster, "sms-probe", task, round_id,
                          deployment.target, deployment.timeout_seconds)


def backend_for(bundle, spdz_home):
    return CollectiveTLSBackend(spdz_home, bundle.mascot, bundle.mascot_credentials_dir, bundle.emp)


def probe(bundle, profile, round_id, backend):
    request = session_request(bundle.deployment, profile, round_id)
    started, connection = time.monotonic(), None
    try:
        connection = open_session(request, bundle.local, backend)
        opened = time.monotonic()
        message = b"GET /health HTTP/1.1\r\nHost: " + request.target.server_name.encode() + b"\r\nConnection: close\r\n\r\n"
        connection.write(WriteRequest(request.session_id, bundle.local.participant_id, 0, (PublicBytes(message),)))
        received = 0
        for sequence in range(1, 65):
            result = connection.read(ReadRequest(request.session_id, sequence, 512))
            received += len(result.share)
            if received > 16384:
                raise ValueError("gateway probe response exceeds limit")
            if result.eof:
                break
        else:
            raise ValueError("gateway probe did not reach authenticated EOF")
        connection.close()
        return dict(session_id=request.session_id, tls_handshake_completed=True,
            authenticated_response_bytes=received, authenticated_eof=True, application_plaintext_opened=False,
            sms_sent=False, handshake_seconds=round(opened-started, 3), total_seconds=round(time.monotonic()-started, 3))
    finally:
        if connection is not None and connection.state not in ("CLOSED", "ABORTED"):
            connection.abort("sms_probe_cleanup")
        backend.cancel()
