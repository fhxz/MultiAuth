"""Finite experiment epoch: persistent native lanes, fresh one-use MPC jobs.

No private inputs, triples, labels, or garbled tables are stored in this pool.
Each reserved lane holds at most one prepared job; failed lanes are never reset.
"""

from contextvars import ContextVar
import json
import os
from pathlib import Path
import subprocess
import threading
import time

from .config import digest
from .errors import ConfigurationError, ContractError, SessionAbortedError
from .native_backend import NativeBackend, canonical_json, default_binary, write_new_json
from .native_transport import EMPPortMap

CURRENT_RUNTIME = ContextVar("tls_smpc_runtime", default=None)


class NativeLane:
    def __init__(self, owner, index, transport):
        from .preprocessing import ready_line
        self.owner, self.index, self.transport = owner, index, transport
        self.busy = self.dead = False
        self.process = self.log = None
        self.offset = 0
        self.path = owner.directory / ("lane-"+str(index)+".stderr")
        self.log = self.path.open("xb", buffering=0)
        os.chmod(self.path, 0o600)
        try:
            self.process = subprocess.Popen([str(owner.binary), "--runtime"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=self.log, start_new_session=True,
                env=dict(os.environ, TLS_SMPC_METRICS="1"))
            public = dict(protocol=owner.description["protocol"], session=owner.session.to_dict(),
                session_id=owner.session.session_id, transport=transport.to_dict(),
                circuit_digest=owner.description["circuit_digest"])
            self.epoch = digest(public)
            payload = dict(public_json=canonical_json(public), job_id=self.epoch,
                local={key:str(getattr(owner.local,key)) for key in
                    ("participant_id", "listen_host", "peer_ca_file", "cert_file", "key_file")})
            self.send("--runtime-init", payload)
            line = ready_line(self.process, owner.session.timeout_seconds+1)
            if line != "TLS_SMPC_RUNTIME_READY "+canonical_json(dict(job_id=self.epoch, status="initialized")):
                # JsonCpp's field ordering is canonical for this ASCII object.
                raise SessionAbortedError("invalid runtime initialization response")
        except BaseException:
            self.close()
            raise

    def send(self, command, payload):
        self.send_inputs(dict(command=command, payload=payload))

    def send_inputs(self, value):
        if self.dead or self.process.poll() is not None:
            raise SessionAbortedError("runtime lane is closed")
        raw = (canonical_json(value)+"\n").encode("ascii")
        if len(raw)>1024*1024:
            raise ContractError("runtime frame too large")
        self.process.stdin.write(raw)
        self.process.stdin.flush()

    def plan(self, command, descriptor):
        from .preprocessing import ready_line
        self.send(command, descriptor)
        return ready_line(self.process, 30)

    def backend(self, backend_type):
        return backend_type(self.owner.binary, description=self.owner.description, planner=self.plan)

    def begin(self, command, payload):
        self.offset = self.path.stat().st_size
        self.send(command, payload)

    def finish(self, run, completed):
        if not completed:
            self.close()
        with self.path.open("rb") as source:
            source.seek(self.offset)
            raw = source.read()
        fd = os.open(str(run/"native.stderr"), os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
        with os.fdopen(fd,"wb") as output:
            output.write(raw)
        with self.owner.lock:
            self.busy = False

    def close(self):
        self.dead = True
        if self.process is not None:
            NativeBackend._kill(self.process)
            self.process.communicate()
        if self.log is not None:
            self.log.close()


class NativeRuntime:
    """N is taken from the validated session; one matching compiled binary per N."""

    def __init__(self, session, local, transport, lanes=5):
        start = time.perf_counter()
        local.validate_for(session.cluster)
        if transport.cluster != session.cluster or type(lanes) is not int or not 1<=lanes<=64:
            raise ConfigurationError("invalid runtime configuration")
        self.session, self.local, self.transport = session, local, transport
        self.binary = default_binary(session.cluster.party_count)
        self.description = NativeBackend(self.binary).describe()
        if self.description["party_count"] != session.cluster.party_count:
            raise ConfigurationError("runtime participant count mismatch")
        self.lock, self.lanes = threading.Lock(), []
        self.closed = False
        self.directory = local.state_dir/"native-runtime"/session.session_id
        self.directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        # Disjoint channels even when participants share the same IP. Include
        # the legacy map because TLS handshake jobs can run alongside this pool.
        occupied = {(c["host"],c["port"]) for c in transport.channels()}
        step = max(128, 4*session.cluster.party_count**2+4)
        maps = []
        for i in range(lanes):
            plan = EMPPortMap(session.cluster, tuple(b+(i+1)*step for b in transport.bases))
            endpoints = {(c["host"],c["port"]) for c in plan.channels()}
            if endpoints & occupied:
                raise ConfigurationError("runtime lane ports overlap")
            occupied |= endpoints
            maps.append(plan)
        try:
            for i, plan in enumerate(maps):
                self.lanes.append(NativeLane(self, i, plan))
            self.initialization_seconds = time.perf_counter()-start
            self.initialization_metrics = {}
            for lane in self.lanes:
                for line in lane.path.read_text().splitlines():
                    if line.startswith("TLS_SMPC_METRIC "):
                        v = json.loads(line[len("TLS_SMPC_METRIC "):])
                        if v["phase"] in ("init_transport", "init_threads", "init_base_ot"):
                            for field in ("seconds", "sent_bytes"):
                                key = v["phase"]+"."+field
                                self.initialization_metrics[key] = self.initialization_metrics.get(key,0)+v[field]
            write_new_json(self.directory/"initialized.json", dict(schema="tls-smpc-runtime/v1",
                session_id=session.session_id, party_count=session.cluster.party_count, lanes=lanes,
                initialization_seconds=self.initialization_seconds, metrics=self.initialization_metrics,
                fresh_material_generated=False, transport_maps=[p.to_dict() for p in maps]))
        except BaseException:
            self.close()
            raise

    def prepare(self, cls, session, local, transport, template, lease_seconds):
        if session.cluster != self.session.cluster or local != self.local or transport != self.transport:
            raise ContractError("preparation differs from runtime configuration")
        with self.lock:
            if self.closed:
                raise SessionAbortedError("runtime closed")
            lane = next((lane for lane in self.lanes if not lane.busy and not lane.dead), None)
            if lane is None:
                raise ContractError("no free initialized lane; consume or discard existing jobs")
            lane.busy = True
        try:
            return cls.prepare(session, local, transport, template, lease_seconds, _lane=lane)
        except BaseException:
            lane.close()  # burn the whole lane, including its OT stream position
            raise

    def close(self):
        self.closed = True
        for lane in self.lanes:
            lane.close()
