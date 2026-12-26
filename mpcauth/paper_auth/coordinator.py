"""One active job per node; node 1 coordinates a mutually authenticated barrier.

Only public job metadata travels through this control channel. Shares go solely
to the local native child. Conflicting concurrent jobs fail closed, not queued.
"""

import hashlib
import json
import socket
import ssl
import threading
import time

from .protocol import (PROTOCOL_VERSION, MAX_MESSAGE_BYTES, ProtocolError,
                       encode_json_line, decode_json_line, public_topology,
                       validate_identifier, validate_username, write_json_atomic)


class Coordinator:
    def __init__(self, store, cluster, endpoint, bridge, ready_timeout=30):
        self.store, self.cluster, self.endpoint, self.bridge = store, cluster, endpoint, bridge
        self.ready_timeout = ready_timeout
        self.lock = threading.RLock()
        self.active = None
        self.closed = False
        self.context = ssl.create_default_context(cafile=bridge.ca)
        self.context.load_cert_chain(bridge.cert, bridge.key)

    def close(self):
        with self.lock:
            self.closed = True
            self.bridge.cancel()

    def enroll(self, message):
        with self.lock:
            if self.active and self.active["username"] == message["username"]:
                raise ProtocolError("registration is locked by an active authentication")
            return self.store.enroll(message)

    def result_path(self, username, round_id):
        return self.store.state_dir / "results" / username / (round_id + ".json")

    def descriptor(self, message):
        description = {key: message[key] for key in
                       ("username", "credential_id", "enrollment_id", "round_id")}
        description.update(self.bridge.description)
        description["participants"] = public_topology(self.cluster)
        digest = hashlib.sha256(json.dumps(description, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        return {**description, "job_id": digest}

    def peer_request(self, endpoint, job, operation="status"):
        request = {"version": PROTOCOL_VERSION, "operation": operation,
                   "sender": self.endpoint["server_id"], "username": job["username"],
                   "round_id": job["round_id"], "job_id": job["job_id"]}
        with socket.create_connection((endpoint["host"], endpoint["peer_control_port"]), timeout=1) as raw:
            with self.context.wrap_socket(raw, server_hostname=endpoint["tls_server_name"]) as connection:
                payload = encode_json_line(request)
                connection.sendall(payload)
                job["control_bytes"] += len(payload)
                with connection.makefile("rb") as stream:
                    line = stream.readline(MAX_MESSAGE_BYTES+1)
                    job["control_bytes"] += len(line)
                    response = decode_json_line(line)
        if (response.get("version") != PROTOCOL_VERSION or not response.get("ok")
                or response.get("server_id") != endpoint["server_id"]
                or response.get("job_id") != job["job_id"]):
            raise ProtocolError("peer control response binding mismatch")
        return response

    def handle_peer(self, message, certificate):
        if message.get("version") != PROTOCOL_VERSION or message.get("operation") not in ("status", "abort"):
            raise ProtocolError("unsupported peer control message")
        sender = next((s for s in self.cluster["servers"] if s["server_id"] == message.get("sender")), None)
        if sender is None or ("DNS", sender["tls_server_name"]) not in certificate.get("subjectAltName", ()):
            raise ProtocolError("peer certificate does not match sender")
        username = validate_username(message.get("username"))
        round_id = validate_identifier(message.get("round_id"), "round_id")
        job_id = validate_identifier(message.get("job_id"), "job_id")
        with self.lock:
            state = self.active
            if state and state["username"] == username and state["round_id"] == round_id:
                if state["job_id"] != job_id:
                    status = "conflict"
                else:
                    if message["operation"] == "abort":
                        state["status"] = "aborted"
                        self.bridge.cancel()
                    status = state["status"]
            elif self.result_path(username, round_id).exists():
                saved = self.store._load(self.result_path(username, round_id))
                status = saved["status"] if saved["job_id"] == job_id else "conflict"
            else:
                status = "busy" if state else "waiting"
        return {"version": PROTOCOL_VERSION, "ok": True, "server_id": self.endpoint["server_id"],
                "job_id": job_id, "status": status}

    def barrier(self, job):
        leader = self.endpoint["server_index"] == 1
        peers = [s for s in self.cluster["servers"] if s["server_id"] != self.endpoint["server_id"]]
        if not leader:
            peers = self.cluster["servers"][:1]
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            with self.lock:
                if self.closed or job["status"] == "aborted":
                    raise ProtocolError("job was cancelled")
            ready = True
            for peer in peers:
                try:
                    response = self.peer_request(peer, job)
                except (OSError, ssl.SSLError):
                    ready = False
                    continue
                status = response["status"]
                if status in ("aborted", "conflict", "completed"):
                    raise ProtocolError("peer cannot join this round: " + status)
                if status not in (("ready", "running") if leader else ("running",)):
                    ready = False
            if ready:
                with self.lock:
                    if self.closed or job["status"] == "aborted":
                        raise ProtocolError("job was cancelled")
                    job["status"] = "running"
                return
            time.sleep(.05)
        raise ProtocolError("timed out waiting for all MPC participants")

    def authenticate(self, message):
        with self.lock:
            if self.closed or self.active is not None:
                raise ProtocolError("MPC node is busy or shutting down; retry with a fresh round")
            stored = self.store.authenticate(message)
            if stored["status"] != "pending_mpc":
                raise ProtocolError("round already used; submit a fresh round id")
            registration = self.store._load(self.store._record_path(message["username"]))
            candidate = self.store._load(self.store._pending_path(message["username"], message["round_id"]))
            job = {**self.descriptor(message), "status": "ready", "control_bytes": 0}
            self.bridge.reset()
            self.active = job
        result = {"job_id": job["job_id"], "round_id": job["round_id"],
                  "enrollment_id": job["enrollment_id"], "circuit_digest": job["circuit_digest"],
                  "accepted": None, "status": "aborted"}
        try:
            self.barrier(job)
            accepted, metrics = self.bridge.run(job["job_id"], registration, candidate)
            with self.lock:
                if job["status"] == "aborted" or self.closed:
                    raise ProtocolError("job was cancelled")
                result.update(status="completed", accepted=accepted)
                if metrics is not None:
                    result["metrics"] = dict(metrics, control_bytes=job["control_bytes"])
        except (ProtocolError, OSError) as exc:
            result["error"] = str(exc)
            with self.lock:
                job["status"] = "aborted"
            for peer in self.cluster["servers"]:
                if peer["server_id"] != self.endpoint["server_id"]:
                    try:
                        self.peer_request(peer, job, "abort")
                    except (OSError, ProtocolError):
                        pass
        finally:
            with self.lock:
                if job["status"] == "aborted" or self.closed:
                    result.update(status="aborted", accepted=None)
                try:
                    write_json_atomic(self.result_path(job["username"], job["round_id"]), result)
                finally:
                    self.active = None
        return result
