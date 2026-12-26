"""Experimental real N-party TLS 1.2 client. All application plaintext stays shared."""

from contextlib import contextmanager
import hashlib
import threading
import time

from . import records, aead_state
from .aead import AeadRequest, GCM_ENCRYPT, GCM_DECRYPT
from .aead_backend import NativeAeadBackend
from .backend import TLSBackend, TLSSession, BackendCapabilities
from .config import digest
from .contracts import LocalShare, PublicBytes, WriteRequest, WriteReceipt, ReadRequest, ReadResult
from .coordination import Coordinator
from .crypto import CryptoRequest, TLS12_PRF_SHA256, SHA256_SUFFIX
from .crypto_backend import NativeCryptoBackend
from .errors import ContractError, SessionAbortedError
from .handshake.policy import RECORD_PROFILE
from .key_exchange_backend import MASCOTKeyExchangeBackend
from .key_schedule_backend import KeyScheduleBackend
from .native_backend import NativeBackend, default_binary, node_lock, write_new_json
from .transcript_hash import public_prefix, suffix_request
from .metrics import CURRENT


class CollectiveTLSBackend(TLSBackend):
    """One local participant; construct one backend per fresh session."""
    def __init__(self, spdz_home, mascot_transport, credential_dir, emp_transport, binary=None, cache_dir=None):
        if mascot_transport.cluster != emp_transport.cluster:
            raise ContractError("TLS backend transports must use the same cluster")
        self.cluster = mascot_transport.cluster
        binary = binary or default_binary(self.cluster.party_count)
        self.crypto = NativeCryptoBackend(binary)
        self.aead = NativeAeadBackend(binary)
        self.compare = NativeBackend(binary)
        # Offline feature probes: an older diagnostic binary must not be
        # advertised as a full-session backend merely because N matches.
        initial, _, _ = public_prefix(b"")
        self.crypto.plan(CryptoRequest("a"*64, "probe", 0, SHA256_SUFFIX,
            LocalShare("unused", b"\0"), LocalShare("tail", bytes(16)), initial.hex().encode()+b":0", 32))
        self.aead.plan(AeadRequest("a"*64, "probe", 0, "b"*64, GCM_ENCRYPT,
                                  bytes(512), True, bytes(12), bytes(13)))
        self.coordinator = Coordinator(MASCOTKeyExchangeBackend(spdz_home, cache_dir))
        self.mascot_transport, self.credential_dir, self.emp_transport = mascot_transport, credential_dir, emp_transport
        self._used = False
        self._use_lock = threading.Lock()
        self._session = None

    def capabilities(self):
        return BackendCapabilities("experimental-native-tls12", (self.crypto.description["party_count"],),
                                   (RECORD_PROFILE,), ("direct_tls",))

    def cancel(self):
        self.crypto.cancel(); self.aead.cancel(); self.compare.cancel()
        self.coordinator.cancel()

    def open_session(self, request, local):
        self.capabilities().validate_for(request)
        local.validate_for(request.cluster)
        if request.cluster != self.cluster:
            raise ContractError("TLS backend cluster mismatch")
        with self._use_lock:
            if self._used:
                raise ContractError("TLS backend is single-use")
            self._used = True
        try:
            prepared = self.coordinator.prepare(request, local, self.mascot_transport, self.credential_dir)
            self.coordinator.derive_keys(prepared, KeyScheduleBackend(self.crypto), self.emp_transport)
            self._session = CollectiveTLSSession(request, local, self, prepared)
            self._session._finish()
            return self._session
        except BaseException:
            if self._session is not None:
                self._session.abort("handshake_failed")
            else:
                self.cancel()
            raise


class CollectiveTLSSession(TLSSession):
    def __init__(self, request, local, backend, prepared):
        self._request, self._local, self._backend, self._prepared = request, local, backend, prepared
        self._mesh, self._relay = prepared.control, prepared.relay
        self._keys = prepared.keys
        self._index = request.cluster.participant(local.participant_id).index
        self._lock = threading.Lock()
        self._state_lock = threading.RLock()
        self._active_token = None
        self._state = "HANDSHAKING"
        self._op = self._out_seq = self._in_seq = self._wire_seq = self._aead_seq = 0
        self._crypto_seq = 2  # 0/1 consumed by EMS
        self._read_buffer = b""
        self._eof = False
        self._seen_nonces = set()
        self._record_preparations = None
        self._key_ids = {direction: digest(dict(protocol="tls12-record-key/v1", session=request.session_id,
            schedule=self._keys.operation_id, direction=direction)) for direction in ("client", "server")}

    @property
    def request(self):
        return self._request

    @property
    def participant_id(self):
        return self._local.participant_id

    @property
    def state(self):
        return self._state

    @contextmanager
    def _operation(self, descriptor, handshake=False):
        if not self._lock.acquire(blocking=False):
            raise ContractError("TLS session allows only one collective operation at a time")
        timer = None
        token = object()
        try:
            if self._state != ("HANDSHAKING" if handshake else "OPEN"):
                raise ContractError("TLS session is not available for this operation")
            if not handshake:
                self._mesh.deadline.end = time.monotonic() + self.request.timeout_seconds
                # A retained session may now belong to a different RPC recorder.
                self._mesh.recorder = CURRENT.get()
                if self._relay is not None:
                    self._relay.recorder = CURRENT.get()
            with self._state_lock:
                self._active_token = token
            timer = threading.Timer(self._mesh.deadline.remaining(), self._timeout, args=(token,))
            timer.daemon = True
            timer.start()
            self._mesh.agree("tls-operation", descriptor)
            yield
            with self._state_lock:
                self._mesh.deadline.remaining()
                if self._state == "ABORTED":
                    raise SessionAbortedError("TLS operation cancelled")
                self._active_token = None
        except BaseException as exc:
            cancelled = self._state == "ABORTED" or self._mesh.deadline.cancelled.is_set()
            self.abort("operation_failed")
            if isinstance(exc, OSError) or (cancelled and isinstance(exc, Exception)):
                raise SessionAbortedError("TLS transport failed ({})".format(type(exc).__name__)) from exc
            raise
        finally:
            with self._state_lock:
                self._active_token = None
            if timer is not None:
                timer.cancel()
            if self._state == "ABORTED":
                self._discard_keys()
            self._lock.release()

    def _timeout(self, token):
        with self._state_lock:
            if self._active_token is token:
                self.abort("timeout")

    def _open_metadata(self, purpose, share):
        messages = self._mesh.exchange("tls-public-output", dict(purpose=purpose, value=share.hex()))
        result = bytearray(len(share))
        for message in messages.values():
            if message["purpose"] != purpose:
                raise SessionAbortedError("TLS public output purpose mismatch")
            value = bytes.fromhex(message["value"])
            if len(value) != len(share):
                raise SessionAbortedError("TLS public output length mismatch")
            for i, byte in enumerate(value):
                result[i] ^= byte
        value = bytes(result)
        self._mesh.agree("tls-public-output", dict(purpose=purpose, value=value.hex()))
        return value

    def _crypto(self, operation):
        self._mesh.agree("tls-crypto", operation.public_descriptor())
        result = self._backend.crypto.compute(self.request, self._local, self._backend.emp_transport, operation)
        self._crypto_seq += 1
        return result.share

    def _prf(self, label, seed):
        return self._crypto(CryptoRequest(self.request.session_id, self.participant_id, self._crypto_seq,
            TLS12_PRF_SHA256, self._keys.master_secret, seed, label, 12))

    def _aead(self, operation):
        self._mesh.agree("tls-aead", operation.public_descriptor())
        if self._state == "OPEN" and self._record_preparations is not None:
            if not self._record_preparations:
                raise ContractError("prepared TLS record schedule exhausted; no live fallback")
            prepared = self._record_preparations.pop(0)
            try:
                result = prepared.consume(operation)
            finally:
                prepared.close()
        else:
            result = self._backend.aead.compute(self.request, self._local, self._backend.emp_transport, operation)
        self._aead_seq += 1
        return result

    def prepare_application_records(self, layout):
        """Prepare a public, bounded record schedule after the handshake.

        Experimental fixed-shape workloads only. Each (direction, size) consumes
        fresh EMP material; real nonce/AAD/ciphertext/tag are checked online.
        Unknown fragmentation or an extra record aborts rather than silently
        doing preprocessing in the measured online phase.
        """
        from .prepared_aead import PreparedAead
        if (not isinstance(layout, (tuple, list)) or not 1 <= len(layout) <= 16
                or any(not isinstance(row, (tuple, list)) or len(row) != 2
                    or row[0] not in ("client", "server") or type(row[1]) is not int
                    or not 0 <= row[1] <= records.MAX_PLAINTEXT for row in layout)):
            raise ContractError("invalid prepared record layout")
        with self._operation(dict(operation="prepare-records", layout=layout, sequence=self._aead_seq)):
            if self._record_preparations:
                raise ContractError("TLS records already prepared")
            self._record_preparations = []
            for offset, (direction, size) in enumerate(layout):
                seal = direction == "client"
                template = AeadRequest(self.request.session_id, self.participant_id, self._aead_seq+offset,
                    self._key_ids[direction], GCM_ENCRYPT if seal else GCM_DECRYPT, bytes(size), seal,
                    bytes(12), bytes(13), b"" if seal else bytes(16))
                self._record_preparations.append(PreparedAead.prepare(
                    self.request, self._local, self._backend.emp_transport, template))
            return dict(records=len(layout), private_inputs_supplied=False)

    def _discard_record_preparations(self):
        if self._record_preparations is not None:
            for prepared in self._record_preparations:
                prepared.close()
            self._record_preparations.clear()

    def _send(self, wire):
        self._mesh.agree("tls-wire", dict(direction="send", wire=wire.hex(), sequence=self._out_seq))
        if self._relay is not None:
            self._relay.send(wire)
        self._mesh.agree("tls-sent", dict(wire_digest=hashlib.sha256(wire).hexdigest(), sequence=self._out_seq))

    def _receive(self):
        if self._relay is not None:
            wire = self._relay.read_record(records.MAX_CIPHERTEXT)
            self._mesh.broadcast("tls-record", dict(number=self._wire_seq, data=wire.hex()))
        else:
            _, value = self._mesh.receive(self.request.cluster.relay_id, {"tls-record"})
            if value["number"] != self._wire_seq:
                raise SessionAbortedError("TLS relay record replay or reordering")
            wire = bytes.fromhex(value["data"])
        records.parse(wire)
        self._mesh.agree("tls-wire", dict(direction="receive", number=self._wire_seq, wire=wire.hex()))
        self._wire_seq += 1
        return wire

    def _encrypt(self, kind, share):
        aad = records.aad(self._out_seq, kind, len(share))
        explicit = self._out_seq.to_bytes(8, "big")
        operation = AeadRequest(self.request.session_id, self.participant_id, self._aead_seq,
            self._key_ids["client"], GCM_ENCRYPT, share, True, self._client_iv+explicit, aad)
        result = self._aead(operation)
        payload = explicit + result.ciphertext + result.tag
        self._send(records.header(kind, len(payload))+payload)
        self._out_seq += 1

    def _decrypt(self, wire):
        kind, payload = records.parse(wire)
        if kind not in (records.ALERT, records.HANDSHAKE, records.APPLICATION) or len(payload) < 24:
            raise SessionAbortedError("unexpected TLS record after ChangeCipherSpec")
        explicit, ciphertext, tag = payload[:8], payload[8:-16], payload[-16:]
        if explicit in self._seen_nonces:
            raise SessionAbortedError("server reused a GCM nonce")
        self._seen_nonces.add(explicit)
        aad = records.aad(self._in_seq, kind, len(ciphertext))
        result = self._aead(AeadRequest(self.request.session_id, self.participant_id, self._aead_seq,
            self._key_ids["server"], GCM_DECRYPT, ciphertext, False, self._server_iv+explicit, aad, tag))
        self._in_seq += 1
        return kind, result.share

    def _finish(self):
        with self._operation(dict(operation="finish", schedule=self._keys.operation_id), handshake=True):
            ivs = self._open_metadata("fixed-ivs", self._keys.client_write_iv.data+self._keys.server_write_iv.data)
            self._client_iv, self._server_iv = ivs[:4], ivs[4:]
            for direction in ("client", "server"):
                self._backend.aead.import_key(self.request.cluster, self._local, self._key_ids[direction],
                                             getattr(self._keys, direction+"_write_key").data)
            verify_data = self._prf(b"client finished", PublicBytes(hashlib.sha256(self._prepared.transcript).digest()))
            client_finished = records.public_share(records.FINISHED_HEADER, self._index) + verify_data
            self._send(records.CHANGE_CIPHER_SPEC)
            self._encrypt(records.HANDSHAKE, client_finished)
            if self._receive() != records.CHANGE_CIPHER_SPEC:
                raise SessionAbortedError("expected server ChangeCipherSpec")
            server_finished = b""
            while len(server_finished) < 16:
                kind, share = self._decrypt(self._receive())
                if kind != records.HANDSHAKE or not share or len(server_finished)+len(share) > 16:
                    raise SessionAbortedError("expected exactly one server Finished message")
                server_finished += share
            transcript_hash = self._crypto(suffix_request(self.request, self.participant_id, self._crypto_seq,
                                                         self._prepared.transcript, client_finished))
            expected = records.public_share(records.FINISHED_HEADER, self._index) + self._prf(
                b"server finished", LocalShare("server-finished-transcript", transcript_hash))
            self._mesh.agree("tls-finished", dict(session=self.request.session_id, compare_bytes=16))
            comparison = self._backend.compare.run_smoke(self.request, self._local, self._backend.emp_transport,
                                                         server_finished, expected)
            if comparison["diagnostic_equal"] is not True:
                raise SessionAbortedError("server Finished verification failed")
            self._mesh.agree("tls-open", dict(session_id=self.request.session_id, finished_verified=True))
            write_new_json(self._prepared._lease.run / "tls-open.json",
                           dict(status="open", session_id=self.request.session_id, participant_id=self.participant_id))
            with self._state_lock:
                if self._state != "HANDSHAKING":
                    raise SessionAbortedError("TLS handshake cancelled before handoff")
                self._prepared._finished_verified = True
                self._state = "OPEN"

    def write(self, request):
        descriptor = request.public_descriptor() if isinstance(request, WriteRequest) else {"operation": "invalid-write"}
        with self._operation(descriptor):
            if not isinstance(request, WriteRequest):
                raise ContractError("expected WriteRequest")
            request.validate_for(self.request, self.participant_id)
            if request.sequence != self._op or self._eof:
                raise ContractError("invalid application sequence or peer already closed")
            data = b"".join(records.public_share(p.data, self._index) if isinstance(p, PublicBytes) else p.data
                            for p in request.parts)
            for offset in range(0, len(data), records.MAX_PLAINTEXT):
                self._encrypt(records.APPLICATION, data[offset:offset+records.MAX_PLAINTEXT])
            self._mesh.agree("tls-result", dict(operation_id=request.operation_id, bytes_sent=len(data)))
            self._op += 1
            return WriteReceipt(request.operation_id, len(data)).validate_for(request)

    def read(self, request):
        descriptor = request.public_descriptor() if isinstance(request, ReadRequest) else {"operation": "invalid-read"}
        with self._operation(descriptor):
            if not isinstance(request, ReadRequest):
                raise ContractError("expected ReadRequest")
            request.validate_for(self.request)
            if request.sequence != self._op:
                raise ContractError("invalid application sequence")
            empty_records = 0
            while not self._read_buffer and not self._eof:
                kind, share = self._decrypt(self._receive())
                if kind == records.APPLICATION:
                    self._read_buffer = share
                    empty_records += not bool(share)
                    if empty_records > 32:
                        raise SessionAbortedError("too many empty TLS records")
                elif kind == records.ALERT and len(share) == 2:
                    alert = self._open_metadata("authenticated-alert", share)
                    if alert != b"\x01\x00":
                        raise SessionAbortedError("server sent an authenticated TLS alert")
                    self._eof = True
                else:
                    raise SessionAbortedError("unsupported post-handshake TLS message")
            result_share, self._read_buffer = self._read_buffer[:request.max_bytes], self._read_buffer[request.max_bytes:]
            result = ReadResult(request.operation_id, self.participant_id, result_share, self._eof)
            self._mesh.agree("tls-result", dict(operation_id=request.operation_id, bytes_read=len(result_share), eof=self._eof))
            self._op += 1
            return result.validate_for(request, self.participant_id)

    def close(self):
        if self._state in ("CLOSED", "ABORTED"):
            return
        if self._record_preparations == []:
            # Teardown is a separate, explicitly measured operation. Its fresh
            # alert computation is allowed after all prepared application work.
            self._record_preparations = None
        with self._operation(dict(operation="close", sequence=self._op)):
            self._encrypt(records.ALERT, records.public_share(b"\x01\x00", self._index))
        with self._state_lock:
            if self._state != "OPEN":
                raise SessionAbortedError("TLS close was cancelled")
            self._state = "CLOSED"
        self._keys = None
        self._read_buffer = b""
        self._prepared.close()
        self._discard_record_preparations()
        self._discard_keys()

    def _discard_keys(self):
        # A timeout can interrupt an active child holding native.lock. Retry
        # after it unwinds in _operation.finally; never mask the original failure.
        try:
            with node_lock(self._local) as root:
                aead_state.discard_keys(root, self._key_ids.values())
        except Exception:
            pass

    def abort(self, reason_code):
        with self._state_lock:
            if self._state == "CLOSED":
                return
            self._state = "ABORTED"
            self._active_token = None
            self._keys = None
            self._read_buffer = b""
            try:
                self._discard_record_preparations()
                self._backend.cancel()
            finally:
                self._discard_keys()
