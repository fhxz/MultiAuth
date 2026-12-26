"""One node's collective server authentication + ECDHE, retaining the TCP owner."""

import fcntl
import hashlib
import os
from pathlib import Path
import secrets
import threading

from ..config import digest
from ..errors import ContractError, SessionAbortedError
from ..handshake import HandshakeState, Phase, ServerVerifier
from ..handshake.codec import encode_client_key_exchange, encode_records
from ..handshake.policy import PROFILE, RECORD_PROFILE, policy_digest
from ..key_exchange_backend import MASCOTKeyExchangeBackend, MASCOTTransport
from ..key_schedule import KeyScheduleRequest
from ..key_schedule_backend import KeyScheduleBackend
from ..native_backend import node_lock, write_new_json
from ..native_transport import EMPPortMap
from .protocol import CoordinationError, Deadline, PROTOCOL, contribution_commitment
from .relay import GatewayRelay
from .transport import ControlMesh


class NodeLease:
    """Separate coordinator lock, so the existing MASCOT node_lock can nest later."""
    def __init__(self, session, local):
        self.fd = None
        self.run = None
        local.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.fd = os.open(local.state_dir / "coordination.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ContractError("node already owns a coordination session or retained connection") from exc
            with node_lock(local) as root:
                run = root / "coordination/sessions" / session.session_id
                run.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    run.mkdir(mode=0o700)
                except FileExistsError as exc:
                    raise ContractError("coordination session already consumed; create a fresh session") from exc
                write_new_json(run / "started.json", dict(protocol=PROTOCOL, session=session.to_dict(),
                    participant_id=local.participant_id, status="consumed"))
                # Persist directory entries as well as the started-file contents.
                for directory in (run, run.parent, run.parent.parent, root):
                    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                self.run = run
        except BaseException:
            self.release()
            raise

    def release(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class PreparedHandshake:
    """Local handle, NOT a TLSSession. Only the relay node owns gateway TCP.

    Keep this handle in the same process for the next handshake stage. Closing
    it releases control sockets, the relay socket and the node lease permanently.
    """
    def __init__(self, verified, key_exchange, transcript, context_id, control, relay, lease, preparation_digest):
        self.verified, self.key_exchange = verified, key_exchange
        self.transcript, self.context_id = transcript, context_id
        self.control, self.relay, self._lease = control, relay, lease
        self.preparation_digest = preparation_digest
        self._closed = False
        self._status = "ecdhe_ready"
        self._finished_verified = False
        self._keys = None
        self._cancel_compute = None
        self._lock = threading.Lock()

    @property
    def closed(self):
        return self._closed

    @property
    def client_key_exchange(self):
        return encode_client_key_exchange(self.key_exchange.client_public_key)

    @property
    def keys(self):
        """Local shares only; available after derive_keys(), never a TLS session."""
        if self.closed or self._keys is None:
            raise ContractError("no live derived-key handle")
        return self._keys

    def public_summary(self):
        summary = dict(protocol=PROTOCOL, status=self._status, session_id=self.verified.session_id,
                    participant_id=self.verified.participant_id, context_id=self.context_id,
                    agreement_digest=self.verified.agreement_digest, preparation_digest=self.preparation_digest,
                    client_public_key=self.key_exchange.client_public_key.hex(),
                    relay_owner=self.relay is not None, closed=self.closed, tls_session_available=False)
        if self._keys is not None:
            summary["key_schedule"] = self._keys.public_summary()
        return summary

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if self._cancel_compute is not None:
                    self._cancel_compute()
                self.control.close()
                if self.relay is not None:
                    self.relay.close()
                write_new_json(self._lease.run / "closed.json", dict(
                    status="closed_after_finished" if self._finished_verified else "closed_before_finished"))
            finally:
                self._keys = None
                self._lease.release()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Coordinator:
    def __init__(self, backend):
        if not isinstance(backend, MASCOTKeyExchangeBackend):
            raise ContractError("coordination requires the real MASCOT ECDHE backend")
        self.backend = backend
        self._lock = threading.Lock()
        self._cancelled = threading.Event()
        self._used = self._preparing = False
        self._mesh = self._relay = self._prepared = None
        self._schedule_backend = None

    def cancel(self):
        with self._lock:
            self._cancelled.set()
            self.backend.cancel()
            if self._schedule_backend is not None:
                self._schedule_backend.cancel()
            if self._mesh is not None:
                self._mesh.close()
            if self._relay is not None:
                self._relay.close()
            if self._prepared is not None:
                self._prepared.close()

    def _expire(self):
        # Avoid an expired timer closing a handle after successful ownership transfer.
        with self._lock:
            if not self._preparing:
                return
            self._cancelled.set()
            self.backend.cancel()
            if self._schedule_backend is not None:
                self._schedule_backend.cancel()
            if self._mesh is not None:
                self._mesh.close()
            if self._relay is not None:
                self._relay.close()

    def prepare(self, session, local, transport, credential_dir):
        local.validate_for(session.cluster)
        if session.target.connection_mode != "direct_tls" or session.target.tls_profile not in (PROFILE, RECORD_PROFILE):
            raise ContractError("coordination v1 requires the fixed TLS 1.2 direct_tls profile")
        if not isinstance(transport, MASCOTTransport) or transport.cluster != session.cluster:
            raise ContractError("MASCOT transport belongs to a different cluster")
        if local.listen_host != "0.0.0.0":
            raise ContractError("MASCOT preparation requires explicit listen_host=0.0.0.0")
        with self._lock:
            if self._used or self._cancelled.is_set():
                raise ContractError("coordinator is single-use; create a new instance")
            self._used = True
        # Offline preparation before starting the collective network timeout.
        plan = self.backend.plan(session.cluster.party_count)
        transport.credentials(credential_dir, session.cluster.participant(local.participant_id).index-1)
        verifier = ServerVerifier.from_file(local.gateway_ca_file)
        if self._cancelled.is_set():
            raise CoordinationError("coordination cancelled during offline preparation")
        lease = NodeLease(session, local)
        deadline = Deadline(session.timeout_seconds, self._cancelled)
        timer = threading.Timer(session.timeout_seconds, self._expire)
        timer.daemon = True
        with self._lock:
            self._preparing = True
        timer.start()
        try:
            self._mesh = ControlMesh(session, local, deadline)
            self._mesh.open()
            configuration = dict(protocol=PROTOCOL, session=session.to_dict(), plan=plan,
                transport=transport.to_dict(), gateway_trust=verifier.trust_digest, policy=policy_digest(session.target.tls_profile))
            self._mesh.agree("configuration", configuration)
            contribution = secrets.token_hex(32)
            commits = self._mesh.exchange("commit", dict(value=contribution_commitment(
                session.session_id, local.participant_id, contribution)))
            reveals = self._mesh.exchange("reveal", dict(value=contribution))
            for peer, value in reveals.items():
                if commits[peer]["value"] != contribution_commitment(session.session_id, peer, value["value"]):
                    raise CoordinationError("public randomness commitment mismatch")
            ordered = [(p.id, reveals[p.id]["value"]) for p in session.cluster.participants]
            self._mesh.agree("randoms", ordered)
            client_random = bytes.fromhex(digest(dict(purpose="client-random", session=session.session_id, values=ordered)))
            context_id = digest(dict(purpose="ephemeral-context", session=session.session_id, values=ordered))
            handshake = HandshakeState(session, local.participant_id, client_random, verifier)
            self._mesh.agree("client-hello", dict(client_hello=handshake.client_hello.hex(), context_id=context_id))
            wire_hash = hashlib.sha256()
            records = 0
            if local.participant_id == session.cluster.relay_id:
                self._relay = GatewayRelay(session.target, deadline)
                self._relay.connect()
                self._relay.send(handshake.client_records())
                while handshake.phase != Phase.SERVER_VERIFIED:
                    record = self._relay.read_record()
                    handshake.feed(record)
                    wire_hash.update(record)
                    self._mesh.broadcast("server-record", dict(number=records, data=record.hex()))
                    records += 1
                verified = handshake.verified_server()
                self._mesh.broadcast("flight-end", dict(records=records, digest=wire_hash.hexdigest()))
            else:
                while True:
                    kind, body = self._mesh.receive(session.cluster.relay_id, {"server-record", "flight-end"})
                    if kind == "flight-end":
                        if body != dict(records=records, digest=wire_hash.hexdigest()):
                            raise CoordinationError("server flight end does not match received records")
                        break
                    if body["number"] != records:
                        raise CoordinationError("server record replay or reordering")
                    record = bytes.fromhex(body["data"])
                    handshake.feed(record)
                    wire_hash.update(record)
                    records += 1
                verified = handshake.verified_server()
            agreement = self._mesh.agree("server-flight", dict(verified=verified.public_descriptor(),
                records=records, wire_digest=wire_hash.hexdigest()))
            operation = verified.key_exchange_request(0, context_id)
            self._mesh.agree("ecdhe-input", dict(operation=operation.public_descriptor(), agreement=agreement))
            deadline.remaining()
            result = self.backend.exchange(session, local, transport, credential_dir, operation)
            result.validate_for(operation)
            if self._relay is not None:
                self._relay.assert_waiting_for_client()
            prepared_digest = self._mesh.agree("ecdhe-output", dict(operation_id=operation.operation_id,
                client_public_key=result.client_public_key.hex(), agreement=agreement))
            if self._relay is not None:
                self._relay.assert_waiting_for_client()
            deadline.remaining()
            handle = PreparedHandshake(verified, result, handshake.transcript, context_id,
                                       self._mesh, self._relay, lease, prepared_digest)
            with self._lock:
                if self._cancelled.is_set():
                    raise CoordinationError("coordination cancelled before handoff")
                write_new_json(lease.run / "result.json", handle.public_summary())
                self._prepared = handle
                self._preparing = False
            return handle
        except BaseException as exc:
            self.cancel()
            try:
                write_new_json(lease.run / "result.json", dict(protocol=PROTOCOL, status="aborted",
                    session_id=session.session_id, error_type=type(exc).__name__, tls_session_available=False))
            finally:
                lease.release()
            if isinstance(exc, (OSError, ValueError, SessionAbortedError)):
                raise CoordinationError("collective preparation aborted: " + str(exc)) from exc
            raise
        finally:
            timer.cancel()
            with self._lock:
                self._preparing = False

    def derive_keys(self, prepared, backend, transport):
        """Continue the same TCP/control session through ClientKeyExchange + EMS.

        The original session deadline still applies. Finished/CCS and application
        records belong to the next stage; keys_ready must not authorize SMS.
        """
        if not isinstance(backend, KeyScheduleBackend) or not isinstance(transport, EMPPortMap):
            raise ContractError("derive_keys requires KeyScheduleBackend and EMPPortMap")
        with self._lock:
            if (prepared is not self._prepared or prepared is None or prepared.closed
                    or prepared._status != "ecdhe_ready" or self._preparing or self._cancelled.is_set()):
                raise ContractError("expected this coordinator's unused live prepared handshake")
            session, local = self._mesh.session, self._mesh.local
            if transport.cluster != session.cluster:
                raise ContractError("key schedule transport cluster mismatch")
            prepared._status = "deriving_keys"
            prepared._cancel_compute = backend.cancel
            self._schedule_backend = backend
            self._preparing = True
        timer = None
        try:
            remaining = self._mesh.deadline.remaining()
            timer = threading.Timer(remaining, self._expire)
            timer.daemon = True
            timer.start()
            request = KeyScheduleRequest(prepared.verified, prepared.key_exchange, prepared.transcript,
                                         prepared.context_id, prepared.preparation_digest)
            request.validate_for(session, local.participant_id)
            write_new_json(prepared._lease.run / "key-schedule-started.json", request.public_descriptor())
            plan = backend.plan(request)
            self._mesh.agree("key-schedule-input", dict(request=request.public_descriptor(),
                                                       plan=plan, transport=transport.to_dict()))
            if self._relay is not None:
                self._relay.assert_waiting_for_client()
                self._relay.send(encode_records(request.client_key_exchange))
            self._mesh.agree("client-key-exchange-sent", dict(operation_id=request.operation_id))
            result = backend.derive(session, local, transport, request, checkpoint=self._mesh.agree)
            self._mesh.agree("key-schedule-output", dict(operation_id=result.operation_id,
                                                        session_hash=result.session_hash.hex()))
            self._mesh.deadline.remaining()
            with self._lock:
                with prepared._lock:
                    if self._cancelled.is_set() or prepared.closed:
                        raise CoordinationError("key schedule cancelled before handoff")
                    write_new_json(prepared._lease.run / "key-schedule-result.json", result.public_summary())
                    prepared._keys = result
                    prepared.transcript = request.ems_transcript
                    prepared._status = "keys_ready"
                    self._preparing = False
            return result
        except BaseException as exc:
            prepared._status = "aborted"
            try:
                write_new_json(prepared._lease.run / "key-schedule-result.json",
                    dict(status="aborted", error_type=type(exc).__name__, tls_session_available=False))
            finally:
                self.cancel()
            if isinstance(exc, (OSError, ValueError, SessionAbortedError)):
                raise CoordinationError("collective key schedule aborted ({})".format(type(exc).__name__)) from exc
            raise
        finally:
            if timer is not None:
                timer.cancel()
            with self._lock:
                self._preparing = False
