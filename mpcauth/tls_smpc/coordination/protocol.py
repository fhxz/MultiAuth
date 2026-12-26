"""Versioned, bounded, public-only control frames bound to an authenticated peer."""

import json
import re
import threading
import time

from ..config import _unique_object, digest, fields
from ..contracts import hex_digest
from ..errors import SessionAbortedError
from ..native_backend import canonical_json

PROTOCOL = "tls-smpc-coordination/v1"
MAX_FRAME = 65536
MAX_RECORD_HEX = 2*(16384+5)
KINDS = {"hello", "commit", "reveal", "agree", "ready", "server-record", "flight-end", "tls-record", "tls-public-output", "sms-verification", "paper-public"}


class CoordinationError(SessionAbortedError):
    pass


class Deadline:
    def __init__(self, seconds, cancelled=None):
        if type(seconds) not in (int, float) or not 0 < seconds <= 3600:
            raise CoordinationError("invalid coordination timeout")
        self.end = time.monotonic() + seconds
        self.cancelled = cancelled or threading.Event()

    def remaining(self):
        remaining = self.end - time.monotonic()
        if self.cancelled.is_set() or remaining <= 0:
            raise CoordinationError("coordination cancelled or timed out")
        return remaining


def _integer(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise CoordinationError("invalid control sequence or record count")


def validate_body(kind, body):
    try:
        if kind == "hello":
            fields(body, ("protocol",), "control hello")
            if body["protocol"] != PROTOCOL:
                raise CoordinationError("control protocol mismatch")
        elif kind in ("commit", "reveal"):
            fields(body, ("value",), "public random contribution")
            hex_digest(body["value"], "public contribution")
        elif kind in ("agree", "ready"):
            fields(body, ("stage", "digest"), "collective agreement")
            if body["stage"] not in ("configuration", "randoms", "client-hello", "server-flight", "ecdhe-input", "ecdhe-output",
                    "key-schedule-input", "client-key-exchange-sent", "key-schedule-master", "key-schedule-output",
                    "tls-operation", "tls-crypto", "tls-aead", "tls-wire", "tls-sent", "tls-public-output",
                    "tls-finished", "tls-open", "tls-result", "sms-challenge-input", "sms-challenge-output",
                    "sms-challenge-stored", "sms-verification-input", "sms-verification-result"):
                raise CoordinationError("unknown agreement stage")
            hex_digest(body["digest"], "agreement digest")
        elif kind == "sms-verification":
            fields(body, ("accepted",), "SMS verification decision")
            if type(body["accepted"]) is not bool:
                raise CoordinationError("invalid SMS verification decision")
        elif kind in ("server-record", "tls-record"):
            fields(body, ("number", "data"), "server record")
            _integer(body["number"])
            value = body["data"]
            if (not isinstance(value, str) or not 12 <= len(value) <= MAX_RECORD_HEX
                    or re.fullmatch(r"(?:[0-9a-f]{2})+", value) is None):
                raise CoordinationError("invalid public server record encoding")
        elif kind == "paper-public":
            fields(body, ("purpose", "value"), "paper TLS public output")
            bounds = {"ephemeral-point":(65,65), "ephemeral-opening":(97,97), "handshake-material":(88,88), "application-ivs":(24,24),
                "client-finished":(32,32), "ciphertext":(1,48), "tag":(16,16), "tag-valid":(16,16), "content-type":(1,1)}
            limits=bounds.get(body["purpose"]) if isinstance(body["purpose"],str) else None
            value=body["value"]
            if limits is None or not isinstance(value,str) or re.fullmatch(r"(?:[0-9a-f]{2})+",value) is None or not limits[0]<=len(value)//2<=limits[1]:
                raise CoordinationError("invalid paper TLS public output")
        elif kind == "tls-public-output":
            fields(body, ("purpose", "value"), "explicit TLS public output")
            sizes = {"fixed-ivs": 8, "authenticated-alert": 2}
            size = sizes.get(body["purpose"]) if isinstance(body["purpose"], str) else None
            if size is None or not isinstance(body["value"], str) or re.fullmatch(r"[0-9a-f]{%d}" % (2*size), body["value"]) is None:
                raise CoordinationError("only fixed IVs and authenticated alerts may be opened")
        elif kind == "flight-end":
            fields(body, ("records", "digest"), "server flight end")
            _integer(body["records"])
            hex_digest(body["digest"], "server wire digest")
        else:
            raise CoordinationError("unknown control message type")
    except ValueError as exc:
        raise CoordinationError("invalid control message fields") from exc
    return body


class Channel:
    """One serial duplex channel; sender identity comes from mTLS, never the frame."""
    def __init__(self, session, local_id, peer_id):
        session.cluster.participant(local_id)
        session.cluster.participant(peer_id)
        if local_id == peer_id:
            raise CoordinationError("self control connection")
        self.session, self.local_id, self.peer_id = session, local_id, peer_id
        self.sent = self.received = 0

    def encode(self, kind, body):
        validate_body(kind, body)
        value = dict(protocol=PROTOCOL, session_id=self.session.session_id,
            cluster_digest=self.session.cluster.cluster_digest, sender=self.local_id,
            recipient=self.peer_id, sequence=self.sent, kind=kind, body=body)
        encoded = canonical_json(value).encode("ascii")
        if len(encoded) > MAX_FRAME:
            raise CoordinationError("control frame exceeds length bound")
        self.sent += 1
        return len(encoded).to_bytes(4, "big") + encoded

    def decode(self, encoded, kinds):
        if type(encoded) is not bytes or not 1 <= len(encoded) <= MAX_FRAME:
            raise CoordinationError("invalid control frame length")
        try:
            value = json.loads(encoded, object_pairs_hook=_unique_object,
                               parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
            fields(value, ("protocol", "session_id", "cluster_digest", "sender", "recipient", "sequence", "kind", "body"),
                   "control frame")
            expected = dict(protocol=PROTOCOL, session_id=self.session.session_id,
                cluster_digest=self.session.cluster.cluster_digest, sender=self.peer_id,
                recipient=self.local_id, sequence=self.received)
            if any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items()):
                raise CoordinationError("control frame identity, session or sequence mismatch")
            if not isinstance(value["kind"], str) or value["kind"] not in kinds:
                raise CoordinationError("unexpected control message phase")
            validate_body(value["kind"], value["body"])
        except (ValueError, TypeError, RecursionError) as exc:
            raise CoordinationError("invalid control frame") from exc
        self.received += 1
        return value["kind"], value["body"]


def recv_exact(connection, length, deadline):
    result = bytearray()
    while len(result) < length:
        connection.settimeout(deadline.remaining())
        block = connection.recv(length-len(result))
        if not block:
            raise CoordinationError("peer or gateway closed the connection")
        result.extend(block)
    return bytes(result)


def contribution_commitment(session_id, participant_id, value):
    return digest(dict(protocol=PROTOCOL, purpose="client-random-contribution", session_id=session_id,
                       participant_id=participant_id, value=value))
