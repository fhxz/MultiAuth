"""Finite experiment worker: one participant, private state in its own process.

The parent is the simulated user. Private pipes replace the management HTTP
service; server-to-server EMP/MASCOT/control channels remain authenticated.
No worker ever receives another worker's credential/challenge/key shares.
"""

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys

from tls_smpc.api import open_session
from tls_smpc.contracts import LocalShare, PublicBytes, ReadRequest, WriteRequest
from tls_smpc.crypto import BYTES_EQUAL, PublicEqualityRequest
from tls_smpc.metrics import Recorder, recording, measured
from tls_smpc.preprocessing import PreparedCrypto
from tls_smpc.runtime import NativeRuntime, CURRENT_RUNTIME
from test_services.receipt import compact_receipt
from .challenge import ChallengeBackend, ChallengePreprocessing, ChallengeRound
from .codec import format_request, request_template
from .config import NodeBundle
from .delivery import VerificationBackend, delivery_session, phase_session
from .gateway import backend_for
from .storage import LocalProfile, read_private, share, API_KEY_BYTES, PHONE_BYTES, ENCODING


class Worker:
    def __init__(self, bundle, spdz_home):
        self.bundle, self.spdz_home = bundle, spdz_home
        credential = read_private(bundle.store_dir/"credentials"/(bundle.deployment.credential_id+".json"))
        expected = dict(schema="sms-auth-credential/v1", deployment_digest=bundle.deployment.binding,
            participant_id=bundle.local.participant_id, credential_id=bundle.deployment.credential_id, encoding=ENCODING)
        if set(credential) != set(expected)|{"api_key_share"} or any(credential[k] != v for k,v in expected.items()):
            raise ValueError("local experiment credential binding mismatch")
        self.api_key = share(credential["api_key_share"], API_KEY_BYTES, "sms-api-key")
        self.profiles, self.used = {}, set()
        self.connection = self.batch = self.private = self.pending_profile = None
        self.runtime = None
        self.sequence = 0
        self.delivered = False

    def initialize(self, request):
        if self.runtime is not None or self.connection is not None or self.batch is not None:
            raise ValueError("initialize before TLS/round preparation")
        session = delivery_session(self.bundle.deployment, request["username"], request["epoch"])
        self.runtime = NativeRuntime(session, self.bundle.local, self.bundle.emp, lanes=5)
        CURRENT_RUNTIME.set(self.runtime)
        return dict(status="initialized", party_count=session.cluster.party_count, lanes=5,
                    initialization_seconds=self.runtime.initialization_seconds,
                    initialization_metrics=self.runtime.initialization_metrics)

    def connect(self, username, round_id):
        if self.connection is not None:
            raise ValueError("TLS connection already exists")
        session = delivery_session(self.bundle.deployment, username, round_id)
        backend = backend_for(self.bundle, self.spdz_home)
        try:
            self.connection = measured("experiment.tls_setup", open_session, session, self.bundle.local, backend)
        except BaseException:
            backend.cancel()
            raise
        self.sequence = 0
        return dict(status="tls_ready", session_id=session.session_id)

    def prepare(self, request):
        if self.batch is not None or request["round_id"] in self.used:
            raise ValueError("round already prepared or consumed")
        round_ = ChallengeRound(self.bundle.deployment.binding, request["username"], request["enrollment_id"],
                               self.bundle.deployment.credential_id, request["round_id"])
        if type(request["registration"]) is not bool or request["tls_mode"] not in ("established", "cold"):
            raise ValueError("invalid experiment mode")
        if request["registration"]:
            if round_.username in self.profiles:
                raise ValueError("user already enrolled")
        elif round_.username not in self.profiles or self.profiles[round_.username].enrollment_id != round_.enrollment_id:
            raise ValueError("user not registered")
        self.used.add(round_.round_id)
        self.batch = dict(round=round_, registration=request["registration"], mode=request["tls_mode"], handles=[])
        self.private = self.pending_profile = None
        self.delivered = False
        batch = self.batch
        challenge = ChallengePreprocessing(self.bundle, round_, combined=True)
        batch["challenge"] = challenge
        measured("experiment.offline_hmac", challenge.prepare)
        session = phase_session(self.bundle.deployment, round_, "format")
        template = format_request(session, self.bundle.local.participant_id, bytes(PHONE_BYTES), bytes(API_KEY_BYTES),
                                  bytes(32), round_.session(self.bundle.deployment).session_id, compact=True)
        batch["format"] = measured("experiment.offline_format", PreparedCrypto.prepare,
            session, self.bundle.local, self.bundle.emp, template)
        batch["handles"].append(batch["format"])
        receipt_session = phase_session(self.bundle.deployment, round_, "receipt")
        expected = compact_receipt(round_.session(self.bundle.deployment).session_id)
        batch["receipt_operation"] = PublicEqualityRequest(receipt_session.session_id, self.bundle.local.participant_id,
            0, BYTES_EQUAL, LocalShare("gateway-receipt", bytes(len(expected))), PublicBytes(expected), output_bytes=16)
        batch["receipt"] = measured("experiment.offline_receipt", PreparedCrypto.prepare,
            receipt_session, self.bundle.local, self.bundle.emp, batch["receipt_operation"])
        batch["handles"].append(batch["receipt"])
        if request["tls_mode"] == "established":
            if self.connection is None or self.connection.state not in ("OPEN", "HANDSHAKE_PREPARED"):
                raise ValueError("established mode requires live TLS before preparation")
            length = len(request_template(self.bundle.deployment.target.server_name,
                round_.session(self.bundle.deployment).session_id, compact=True)[0])
            measured("experiment.offline_records", self.connection.prepare_application_records,
                     [("client", length), ("server", len(expected))])
        elif self.connection is not None:
            raise ValueError("cold mode cannot reuse an established connection")
        return dict(status="ready", round_id=round_.round_id, challenge_generated=False,
                    application_prepared=request["tls_mode"] == "established")

    def begin(self, request):
        batch = self.batch
        if batch is None or batch.get("started") or request["round_id"] != batch["round"].round_id:
            raise ValueError("no matching unused preparation")
        batch["started"] = True
        round_ = batch["round"]
        if batch["registration"]:
            profile = LocalProfile(round_.username, round_.enrollment_id, round_.credential_id,
                self.bundle.local.participant_id, self.bundle.deployment.binding,
                share(request["phone_share"], PHONE_BYTES, "sms-phone"), self.api_key, "pending_registration")
            self.pending_profile = profile
        else:
            if "phone_share" in request:
                raise ValueError("authentication cannot replace enrollment")
            profile = self.profiles[round_.username]
        if batch["mode"] == "cold":
            self.connect(round_.username, round_.round_id)
        backend = ChallengeBackend(self.bundle, prepared=batch["challenge"].handles, combined=True)
        measured("experiment.online_challenge", backend.prepare, profile, round_.round_id,
                 lambda private: setattr(self, "private", private))
        session = phase_session(self.bundle.deployment, round_, "format")
        request_id = round_.session(self.bundle.deployment).session_id
        operation = format_request(session, self.bundle.local.participant_id, profile.phone.data,
                                   profile.api_key.data, self.private.challenge_share, request_id, compact=True)
        wire = measured("experiment.online_format", batch["format"].consume, operation).share
        conn = self.connection
        measured("experiment.online_write", conn.write, WriteRequest(conn.request.session_id,
            self.bundle.local.participant_id, self.sequence, (LocalShare("sms-http-request", wire),)))
        self.sequence += 1
        received = bytearray()
        expected = compact_receipt(request_id)
        while len(received) < len(expected):
            result = measured("experiment.online_read", conn.read,
                              ReadRequest(conn.request.session_id, self.sequence, 512))
            self.sequence += 1
            received.extend(result.share)
            if result.eof or len(received) > len(expected):
                raise ValueError("incomplete or excessive gateway receipt")
        check = replace(batch["receipt_operation"], key=LocalShare("gateway-receipt", bytes(received)))
        if not measured("experiment.online_receipt", batch["receipt"].consume, check).equal:
            raise ValueError("gateway receipt does not acknowledge this exact request")
        self.delivered = True
        return dict(status="delivered", round_id=round_.round_id, request_id=request_id)

    def verify(self, request):
        if self.private is None or not self.delivered or request["round_id"] != self.private.round.round_id:
            raise ValueError("no delivered unused challenge")
        private, self.private = self.private, None  # burn before parsing/networking
        self.delivered = False
        response = bytes.fromhex(request["response_hex"])
        if len(response) != 32:
            raise ValueError("invalid node response")
        result = measured("experiment.online_verify", VerificationBackend(self.bundle, "compact-v1").verify, private, response)
        status = "rejected"
        if result["accepted"]:
            if self.pending_profile is not None:
                self.profiles[self.pending_profile.username] = replace(self.pending_profile, profile_status="registered")
                status = "registered"
            else:
                status = "authenticated"
        self.pending_profile = None
        self.discard_batch()
        return dict(status=status, round_id=private.round.round_id, accepted=result["accepted"])

    def discard_batch(self):
        if self.batch is not None:
            if "challenge" in self.batch:
                self.batch["challenge"].cancel()
            for handle in self.batch["handles"]:
                handle.close()
            self.batch = None

    def close_connection(self):
        if self.connection is not None:
            try:
                measured("experiment.tls_close", self.connection.close)
            finally:
                if self.connection.state not in ("CLOSED", "ABORTED"):
                    self.connection.abort("experiment_end")
                self.connection = None
        return dict(status="closed")

    def close(self):
        self.discard_batch()
        if self.connection is not None:
            self.connection.abort("experiment_stopped")
            self.connection = None
        self.private = self.pending_profile = None
        if self.runtime is not None:
            self.runtime.close()
            CURRENT_RUNTIME.set(None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--spdz-home", type=Path, required=True)
    parser.add_argument("--tls-backend", choices=("legacy", "paper13"), default="legacy")
    args = parser.parse_args()
    worker_type = Worker
    if args.tls_backend == "paper13":
        from .paper_tls import PaperWorker
        worker_type = PaperWorker
    worker = worker_type(NodeBundle(args.config), args.spdz_home)
    try:
        print(json.dumps(dict(status="worker_ready", participant_id=worker.bundle.local.participant_id)), flush=True)
        for line in sys.stdin:
            recorder = Recorder()
            try:
                if len(line)>16384:
                    raise ValueError("experiment control frame too large")
                request = json.loads(line)
                with recording(recorder):
                    command = request["command"]
                    if command == "initialize": result = worker.initialize(request)
                    elif command == "prepare_tls": result = worker.prepare_tls()
                    elif command == "connect": result = worker.connect(request["username"], request["round_id"])
                    elif command == "prepare": result = worker.prepare(request)
                    elif command == "begin": result = worker.begin(request)
                    elif command == "verify": result = worker.verify(request)
                    elif command == "close": result = worker.close_connection()
                    else: raise ValueError("unknown experiment operation")
                result["metrics"] = recorder.snapshot()
            except Exception as exc:
                # No traceback or input payloads on the public result channel.
                if worker.batch is not None:
                    worker.close()
                result = dict(status="error", error_type=type(exc).__name__, metrics=recorder.snapshot())
            print(json.dumps(result), flush=True)
    finally:
        worker.close()


if __name__ == "__main__":
    main()
