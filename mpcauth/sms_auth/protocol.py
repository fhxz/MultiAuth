"""Bounded mTLS RPC; registration and verification carry node-specific secrets."""

import json

from tls_smpc.config import _unique_object, fields, identifier
from tls_smpc.contracts import hex_digest
from tls_smpc.native_backend import canonical_json

PROTOCOL = "sms-auth-rpc/v1"
MAX_FRAME = 16384
OPERATIONS = ("inspect", "register", "prepare_tls", "prepare_challenge", "begin_prepared_challenge",
              "probe_tls", "begin_challenge", "deliver_challenge", "verify_response")


def receive(connection, on_bytes=None):
    def exact(size):
        value = bytearray()
        while len(value) < size:
            block = connection.recv(size-len(value))
            if not block:
                raise ValueError("truncated SMS RPC frame")
            value.extend(block)
        return bytes(value)
    size = int.from_bytes(exact(4), "big")
    if not 1 <= size <= MAX_FRAME:
        raise ValueError("SMS RPC frame exceeds limit")
    raw = exact(size)
    if on_bytes is not None:
        on_bytes(size+4)
    return json.loads(raw, object_pairs_hook=_unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def send(connection, value):
    raw = canonical_json(value).encode("ascii")
    if not 1 <= len(raw) <= MAX_FRAME:
        raise ValueError("SMS RPC frame exceeds limit")
    connection.sendall(len(raw).to_bytes(4, "big")+raw)
    return len(raw)+4


def validate_request(value, deployment):
    operation = value.get("operation") if isinstance(value, dict) else None
    private_fields = {"verify_response": ("response_hex",), "register": ("phone_share",)}.get(operation, ())
    fields(value, ("protocol", "deployment_digest", "operation", "username", "round_id", *private_fields), "SMS request")
    if value["protocol"] != PROTOCOL or value["deployment_digest"] != deployment.binding or value["operation"] not in OPERATIONS:
        raise ValueError("unsupported SMS request or deployment")
    identifier(value["username"], "username")
    hex_digest(value["round_id"], "round_id")
    if operation == "verify_response":
        hex_digest(value["response_hex"], "response_hex")
    elif operation == "register":
        from .storage import share, PHONE_BYTES
        share(value["phone_share"], PHONE_BYTES, "sms-phone")
    return value


def response(request, participant_id, status, details):
    return dict(protocol=PROTOCOL, deployment_digest=request["deployment_digest"],
        participant_id=participant_id, operation=request["operation"], username=request["username"],
        round_id=request["round_id"], status=status,
        authentication_complete=(request["operation"] == "verify_response" and status == "authenticated"), details=details)


def validate_response(value, request, participant_id):
    fields(value, ("protocol", "deployment_digest", "participant_id", "operation", "username", "round_id",
                   "status", "authentication_complete", "details"), "SMS response")
    expected = response(request, participant_id, value["status"], value["details"])
    if value != expected or value["authentication_complete"] is not expected["authentication_complete"]:
        raise ValueError("SMS response binding mismatch")
    if value["status"] not in ("provisioned", "registration_pending", "registered", "tls_ready", "preprocessing_ready", "tls_probe_completed", "awaiting_response", "delivered", "authenticated", "rejected", "error", "busy") or not isinstance(value["details"], dict):
        raise ValueError("invalid SMS response status")
    if value["status"] in ("authenticated", "registered", "rejected") and request["operation"] != "verify_response":
        raise ValueError("authentication status requires a verification request")
    return value
