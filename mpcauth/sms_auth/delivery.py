"""Secret HTTP request through real collective TLS; only receipt validity is opened."""

import hmac
import threading
from tls_smpc.metrics import measured

from tls_smpc.api import open_session
from tls_smpc.config import digest, identifier
from tls_smpc.contracts import LocalShare, ReadRequest, SessionRequest, WriteRequest
from tls_smpc.coordination.protocol import Deadline
from tls_smpc.coordination.transport import ControlMesh
from tls_smpc.crypto_backend import NativeCryptoBackend
from tls_smpc.native_backend import NativeBackend, default_binary
from tls_smpc.records import public_share
from .codec import format_request, receipt, receipt_check, request_template
from .gateway import backend_for
from tls_smpc.contracts import hex_digest


def delivery_session(deployment, username, round_id):
    """Public binding known before phone enrollment or challenge generation."""
    identifier(username, "username")
    hex_digest(round_id, "round_id")
    return SessionRequest(deployment.cluster, "sms-delivery",
        digest(dict(protocol="sms-preconnected-delivery/v1", deployment=deployment.binding,
                    username=username, round_id=round_id)), round_id,
        deployment.target, deployment.timeout_seconds)


def tls_preparation_summary(deployment, username, round_id):
    session = delivery_session(deployment, username, round_id)
    return dict(session_id=session.session_id, state="tls_ready", username=username, round_id=round_id,
        tls_handshake_completed=True, application_data_sent=False, sms_sent=False,
        scope="pre-established-live-tls-connection", lease_seconds=300)


def phase_session(deployment, round_, purpose):
    if purpose == "delivery":
        return delivery_session(deployment, round_.username, round_.round_id)
    original = round_.session(deployment)
    return SessionRequest(deployment.cluster, "sms-"+purpose,
        digest(dict(protocol="sms-phase/v1", challenge_session=original.session_id, purpose=purpose)),
        round_.round_id, deployment.target, deployment.timeout_seconds)


def delivery_summary(deployment, round_):
    request_id = round_.session(deployment).session_id
    return dict(request_id=request_id, session_id=phase_session(deployment, round_, "delivery").session_id,
        tls_handshake_completed=True, gateway_receipt_verified=True, authenticated_eof=True,
        sms_sent=True, delivery="simulated", challenge_opened=False,
        request_bytes=len(request_template(deployment.target.server_name, request_id)[0]),
        response_bytes=len(receipt(request_id)))


def verification_summary(deployment, round_, accepted):
    return dict(round=round_.to_dict(), session_id=phase_session(deployment, round_, "verification").session_id,
        accepted=accepted, state="consumed", gateway_receipt_verified=True)


class DeliveryBackend:
    def __init__(self, bundle, spdz_home, connection=None):
        self.bundle = bundle
        self.codec = NativeCryptoBackend(default_binary(bundle.deployment.cluster.party_count))
        self.compare = NativeBackend(default_binary(bundle.deployment.cluster.party_count))
        self.connection = connection
        self.tls = backend_for(bundle, spdz_home) if connection is None else None

    def cancel(self):
        self.codec.cancel(); self.compare.cancel()
        if self.tls is not None:
            self.tls.cancel()
        if self.connection is not None and self.connection.state not in ("CLOSED", "ABORTED"):
            self.connection.abort("delivery_cancelled")

    def deliver(self, profile, private):
        deployment, local = self.bundle.deployment, self.bundle.local
        request_id = private.round.session(deployment).session_id
        format_session = phase_session(deployment, private.round, "format")
        operation = format_request(format_session, local.participant_id, profile.phone.data,
            profile.api_key.data, private.challenge_share, request_id)
        request_share = measured("sms.request_format", self.codec.compute, format_session, local, self.bundle.emp, operation).share
        session = phase_session(deployment, private.round, "delivery")
        connection = self.connection
        try:
            if connection is None:
                connection = measured("sms.tls_handshake", open_session, session, local, self.tls)
            elif connection.request != session or connection.state != "OPEN":
                raise ValueError("prepared TLS connection binding or state mismatch")
            measured("sms.tls_write", connection.write, WriteRequest(session.session_id, local.participant_id, 0,
                (LocalShare("sms-http-request", request_share),)))
            received = bytearray()
            for sequence in range(1, 9):
                result = measured("sms.tls_read", connection.read, ReadRequest(session.session_id, sequence, 512))
                received.extend(result.share)
                if len(received) > 1024:
                    raise ValueError("gateway response exceeds experiment limit")
                if result.eof:
                    break
            else:
                raise ValueError("missing authenticated gateway EOF")
            measured("sms.tls_close", connection.close)
            check_session = phase_session(deployment, private.round, "receipt")
            check = receipt_check(check_session, local.participant_id, bytes(received), request_id)
            flag = measured("sms.receipt_compare", self.codec.compute, check_session, local, self.bundle.emp, check).share
            expected = public_share(bytes(15)+b"\x01", deployment.cluster.participant(local.participant_id).index)
            decision = measured("sms.receipt_open_boolean", self.compare.run_smoke, check_session, local, self.bundle.emp, flag, expected)
            if decision["diagnostic_equal"] is not True:
                raise ValueError("gateway did not acknowledge this exact SMS request")
            return delivery_summary(deployment, private.round)
        finally:
            if connection is not None and connection.state not in ("CLOSED", "ABORTED"):
                connection.abort("sms_delivery_failed")
            self.cancel()


class VerificationBackend:
    def __init__(self, bundle, receipt_profile="v1"):
        if receipt_profile not in ("v1", "compact-v1"):
            raise ValueError("unknown receipt profile")
        self.bundle = bundle
        self.receipt_profile = receipt_profile
        self.cancelled = threading.Event()
        self.lock = threading.Lock()
        self.mesh = None

    def cancel(self):
        self.cancelled.set()
        with self.lock:
            if self.mesh is not None:
                self.mesh.close()

    def verify(self, private, response):
        deployment = self.bundle.deployment
        session = phase_session(deployment, private.round, "verification")
        try:
            with self.lock:
                if self.cancelled.is_set():
                    raise ValueError("verification cancelled")
                self.mesh = ControlMesh(session, self.bundle.local, Deadline(session.timeout_seconds, self.cancelled))
            self.mesh.open()
            delivery = delivery_summary(deployment, private.round)
            if self.receipt_profile == "compact-v1":
                from test_services.receipt import compact_receipt
                delivery.update(authenticated_eof=False, response_framing="content-length",
                    request_bytes=len(request_template(deployment.target.server_name, delivery["request_id"], compact=True)[0]),
                    response_bytes=len(compact_receipt(delivery["request_id"])))
            self.mesh.agree("sms-verification-input", dict(round=private.round.to_dict(), delivery=delivery))
            decisions = self.mesh.exchange("sms-verification", dict(accepted=hmac.compare_digest(private.expected_response, response)))
            accepted = all(value["accepted"] for value in decisions.values())
            summary = verification_summary(deployment, private.round, accepted)
            self.mesh.agree("sms-verification-result", summary)
            self.mesh.deadline.remaining()
            return summary
        finally:
            self.cancel()
