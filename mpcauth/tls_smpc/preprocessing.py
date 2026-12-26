"""One-use, in-memory EMP preparation for an EXACT public crypto descriptor.

No private input is sent until consume(). Public constants must already be
known; this is not yet a generic pool for future TLS handshake messages.
"""

import json
import os
import selectors
import subprocess
import threading
import time

from .config import digest
from .contracts import LocalShare
from .crypto import CryptoRequest, CryptoResult, PrivateCryptoRequest, PrivateCryptoResult, PublicEqualityRequest, PublicEqualityResult, PrivateBatchRequest, PrivateBatchResult
from .crypto_backend import NativeCryptoBackend, parse_crypto_result
from .errors import ContractError, SessionAbortedError
from .metrics import CURRENT, Recorder, native_metrics
from .native_backend import NativeBackend, canonical_json, default_binary, node_lock, write_new_json
from .native_transport import EMPPortMap


def ready_line(process, timeout):
    """Bound both partial lines and waiting; never persist stdout."""
    deadline, buffer = time.monotonic()+timeout, bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline-time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise SessionAbortedError("preprocessing readiness timeout")
            value = os.read(process.stdout.fileno(), 1)
            if not value:
                raise SessionAbortedError("preprocessing worker exited before ready")
            if value == b"\n":
                return bytes(buffer).decode("ascii")
            buffer.extend(value)
            if len(buffer)>16384:
                raise SessionAbortedError("invalid preprocessing readiness frame")


class PreparedCrypto:
    """Local live handle. Close on cancellation; restart cannot resurrect it."""

    request_type = CryptoRequest
    backend_type = NativeCryptoBackend
    command = "--crypto-prepare"
    directory = "native-prepared"

    @staticmethod
    def template(operation):
        return operation

    def inputs(self, operation):
        return dict(job_id=self.job_id, key_share=operation.key.data.hex(),
                    data_share=operation.data.data.hex() if isinstance(operation.data, LocalShare) else "")

    def parse(self, stdout, operation):
        result = parse_crypto_result(stdout, getattr(self, "result_code", self.process.returncode), self.plan,
                                     self.session, operation, self.job_id)
        if isinstance(operation, PublicEqualityRequest):
            return PublicEqualityResult.parse(operation, result["public_hex"])
        if isinstance(operation, PrivateBatchRequest):
            return PrivateBatchResult(operation.operation_id, self.local.participant_id,
                bytes.fromhex(result["private_hex"])).validate_for(operation)
        if isinstance(operation, PrivateCryptoRequest):
            return PrivateCryptoResult(operation.operation_id, self.local.participant_id,
                operation.recipient_index, bytes.fromhex(result["private_hex"])).validate_for(operation, self.session)
        return CryptoResult(operation.operation_id, self.local.participant_id,
                            bytes.fromhex(result["share_hex"])).validate_for(operation)

    @classmethod
    def prepare(cls, session, local, transport, template, lease_seconds=600, *, _lane=None):
        from .runtime import CURRENT_RUNTIME
        runtime = CURRENT_RUNTIME.get()
        if runtime is not None and _lane is None:
            return runtime.prepare(cls, session, local, transport, template, lease_seconds)
        start = time.perf_counter()
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 3600:
            raise ContractError("invalid preprocessing lease")
        if not isinstance(template, cls.request_type):
            raise ContractError("expected crypto template")
        template = cls.template(template)
        template.validate_for(session, local.participant_id)
        local.validate_for(session.cluster)
        if not isinstance(transport, EMPPortMap) or transport.cluster != session.cluster:
            raise ContractError("preprocessing transport mismatch")
        backend = (_lane.backend(cls.backend_type) if _lane is not None
                   else cls.backend_type(default_binary(session.cluster.party_count)))
        plan_start = time.perf_counter()
        plan = backend.plan(template)
        plan_seconds = time.perf_counter()-plan_start
        if _lane is not None:
            transport = _lane.transport
        public = dict(protocol=plan["protocol"], session=session.to_dict(), session_id=session.session_id,
            transport=transport.to_dict(), circuit_digest=plan["circuit_digest"],
            operation=template.public_descriptor(), operation_id=template.operation_id)
        self = cls()
        self.lock = threading.Lock()
        self.process = self.log = None
        self.lane = _lane
        self.released = False
        self.runtime_completed = False
        self.plan_seconds = plan_seconds
        self.used = False
        self.session, self.local, self.plan = session, local, plan
        self.descriptor, self.job_id = template.public_descriptor(), digest(public)
        self.ready_at = self.expires = None
        with node_lock(local) as root:
            parent = root/cls.directory/session.session_id
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.run = parent/str(template.sequence)
            self.run.mkdir(mode=0o700, exist_ok=False)
            write_new_json(self.run/"started.json", dict(schema="tls-smpc-prepared/v1", public=public,
                job_id=self.job_id, lease_seconds=lease_seconds, private_inputs_supplied=False))
            try:
                payload = dict(public_json=canonical_json(public), job_id=self.job_id, lease_seconds=lease_seconds,
                    local={k:str(getattr(local,k)) for k in ("participant_id", "listen_host", "peer_ca_file", "cert_file", "key_file")})
                raw = (canonical_json(payload)+"\n").encode("ascii")
                if len(raw)>1024*1024:
                    raise ContractError("preprocessing input too large")
                if self.lane is not None:
                    self.process = self.lane.process
                    self.lane.begin(cls.command, payload)
                else:
                    self.log = os.fdopen(os.open(self.run/"native.stderr", os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "wb")
                    env = dict(os.environ, TLS_SMPC_METRICS="1")
                    self.process = subprocess.Popen([str(backend.binary), cls.command], stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, stderr=self.log, env=env, start_new_session=True)
                    self.process.stdin.write(raw); self.process.stdin.flush()
                line = ready_line(self.process, session.timeout_seconds+1)
                prefix = "TLS_SMPC_PREPARED "
                if not line.startswith(prefix) or json.loads(line[len(prefix):]) != dict(job_id=self.job_id, status="ready"):
                    raise SessionAbortedError("invalid preprocessing readiness binding")
                self.ready_at = time.monotonic()
                self.expires = self.ready_at+lease_seconds
                self.offline_wall_seconds = time.perf_counter()-start
                write_new_json(self.run/"ready.json", dict(job_id=self.job_id, status="ready",
                    private_inputs_supplied=False, offline_wall_seconds=self.offline_wall_seconds,
                    public_plan_seconds=self.plan_seconds, runtime_reused=self.lane is not None))
                return self
            except BaseException:
                self.close()
                raise

    def _terminate(self):
        if self.lane is not None:
            if not self.released:
                self.released = True
                self.lane.finish(self.run, self.runtime_completed)
            return
        if self.process is not None:
            NativeBackend._kill(self.process)
            self.process.communicate()
        if self.log is not None:
            self.log.close()

    def close(self):
        # Do not wait for consume()'s lock before interrupting its network wait.
        if self.process is not None and not self.released:
            NativeBackend._kill(self.process)
        with self.lock:
            if not self.used:
                self.used = True
                write_new_json(self.run/"aborted.json", dict(job_id=self.job_id, status="aborted"))
            self._terminate()

    def consume(self, operation):
        start = time.perf_counter()
        with self.lock:
            if self.used:
                raise ContractError("preprocessing material already consumed or aborted")
            self.used = True
            # Consume before validation/input/networking. No failing attempt can retry.
            write_new_json(self.run/"consumed.json", dict(job_id=self.job_id, status="consumed"))
            status = "aborted"
            try:
                if (time.monotonic() >= self.expires or self.process.poll() is not None):
                    raise SessionAbortedError("preprocessing worker expired")
                if not isinstance(operation, self.request_type) or self.template(operation).public_descriptor() != self.descriptor:
                    raise ContractError("online operation differs from prepared descriptor")
                operation.validate_for(self.session, self.local.participant_id)
                values = self.inputs(operation)
                self.idle_seconds = time.monotonic()-self.ready_at
                with node_lock(self.local):
                    if self.lane is not None:
                        self.lane.send_inputs(values)
                        stdout = ready_line(self.process, self.session.timeout_seconds+1)
                        self.result_code = 0
                    else:
                        stdout, _ = self.process.communicate((canonical_json(values)+"\n").encode("ascii"),
                            timeout=self.session.timeout_seconds+1)
                        stdout = stdout.decode("ascii")
                output = self.parse(stdout, operation)
                self.runtime_completed = True
                status = "completed"
                return output
            finally:
                self._terminate()
                self.online_wall_seconds = time.perf_counter()-start
                recorder = Recorder()
                native_metrics((self.run/"native.stderr").read_text(), recorder)
                self.metrics = recorder.snapshot()
                current = CURRENT.get()
                if current is not None:
                    for name, value in self.metrics.items():
                        current.add("prepared."+name, value)
                    current.add("prepared.public_plan.seconds", self.plan_seconds)
                write_new_json(self.run/"result.json", dict(job_id=self.job_id, status=status,
                    offline_wall_seconds=self.offline_wall_seconds, online_wall_seconds=self.online_wall_seconds,
                    idle_seconds=getattr(self,"idle_seconds",None), public_plan_seconds=self.plan_seconds,
                    runtime_reused=self.lane is not None, metrics=self.metrics))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
