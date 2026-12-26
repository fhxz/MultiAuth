"""Experiment operator client: public all-N status and collective TLS probes."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import getpass
import hmac
from pathlib import Path
import secrets
import socket
import ssl
import sys

from tls_smpc.config import fields, load_json
from tls_smpc.contracts import hex_digest
from .config import Deployment
from . import protocol
from .storage import API_KEY_BYTES, ENCODING, PHONE_BYTES
from .challenge import ChallengeRound
from .challenge import response_message, preparation_summary
from .delivery import delivery_summary, verification_summary, tls_preparation_summary


class Client:
    def __init__(self, path):
        path = Path(path).resolve()
        value = load_json(path)
        names = ("deployment_file", "peer_ca_file", "cert_file", "key_file")
        fields(value, ("schema", *names), "SMS client")
        if value["schema"] != "sms-auth-client/v1" or any(not isinstance(value[n], str) or not value[n] for n in names):
            raise ValueError("invalid SMS client configuration")
        paths = {name: path.parent/value[name] for name in names}
        self.deployment = Deployment.load(paths["deployment_file"])
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_verify_locations(cafile=paths["peer_ca_file"])
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(paths["cert_file"], paths["key_file"])
        self.metrics = None  # Optional experiment recorder; never carries secrets.

    def call(self, participant, request):
        with socket.create_connection((participant.host, self.deployment.service_port(participant.id)), timeout=10) as raw:
            with self.context.wrap_socket(raw, server_hostname=participant.tls_server_name) as connection:
                connection.settimeout(10 if request["operation"] == "inspect" else self.deployment.timeout_seconds+30)
                sent = protocol.send(connection, request)
                recorder = self.metrics
                if recorder is not None:
                    recorder.add("client_rpc.sent_bytes", sent)
                value = protocol.receive(connection, (lambda n: recorder.add("client_rpc.received_bytes", n)) if recorder is not None else None)
                return protocol.validate_response(value, request, participant.id)

    def collective(self, operation, username, round_id=None, responses_by_node=None):
        request = dict(protocol=protocol.PROTOCOL, deployment_digest=self.deployment.binding,
            operation=operation, username=username, round_id=round_id or secrets.token_hex(32))
        if operation in ("verify_response", "register"):
            if not isinstance(responses_by_node, dict) or set(responses_by_node) != {p.id for p in self.deployment.cluster.participants}:
                raise ValueError("operation requires one input for every node")
            field = "response_hex" if operation == "verify_response" else "phone_share"
            requests = [dict(request, **{field: responses_by_node[p.id]}) for p in self.deployment.cluster.participants]
        else:
            requests = [request for _ in self.deployment.cluster.participants]
        for item in requests:
            protocol.validate_request(item, self.deployment)
        with ThreadPoolExecutor(max_workers=self.deployment.cluster.party_count) as pool:
            futures = [pool.submit(self.call, p, item) for p, item in zip(self.deployment.cluster.participants, requests)]
            responses = [f.result() for f in futures]
        expected_status = {"inspect": "provisioned", "register": "registration_pending", "prepare_tls": "tls_ready",
                           "prepare_challenge": "preprocessing_ready", "begin_prepared_challenge": "awaiting_response", "probe_tls": "tls_probe_completed",
                           "begin_challenge": "awaiting_response", "deliver_challenge": "delivered",
                           "verify_response": "authenticated"}[operation]
        if operation == "verify_response" and all(r["status"] == "rejected" for r in responses):
            expected_status = "rejected"
        if operation == "verify_response" and all(r["status"] == "registered" for r in responses):
            expected_status = "registered"
        if any(r["status"] != expected_status for r in responses):
            raise ValueError("not all SMS nodes completed the operation")
        if operation == "prepare_tls":
            expected = dict(tls_preparation=tls_preparation_summary(self.deployment, username, request["round_id"]))
            if any(r["details"] != expected for r in responses):
                raise ValueError("TLS readiness binding mismatch")
            return dict(operation=operation, status=expected_status, party_count=len(responses),
                round_id=request["round_id"], authentication_complete=False, registration_complete=False, nodes=responses)
        profiles = [r["details"] if operation == "inspect" else r["details"]["profile"] for r in responses]
        enrollments = set()
        for participant, profile in zip(self.deployment.cluster.participants, profiles):
            fields(profile, ("username", "enrollment_id", "credential_id", "participant_id", "deployment_digest",
                "profile_status", "phone_ownership_verified", "phone_share_bytes", "api_key_share_bytes", "encoding"), "public SMS profile")
            expected = dict(username=username, enrollment_id=hex_digest(profile["enrollment_id"], "enrollment_id"),
                credential_id=self.deployment.credential_id, participant_id=participant.id,
                deployment_digest=self.deployment.binding, profile_status=profile["profile_status"],
                phone_ownership_verified=False, phone_share_bytes=PHONE_BYTES, api_key_share_bytes=API_KEY_BYTES, encoding=ENCODING)
            if (profile != expected or profile["phone_ownership_verified"] is not False
                    or profile["profile_status"] not in ("experiment_preprovisioned", "pending_registration", "registered")):
                raise ValueError("SMS node profile metadata mismatch")
            enrollments.add(profile["enrollment_id"])
        if len(enrollments) != 1:
            raise ValueError("SMS nodes belong to different enrollment batches")
        states = {p["profile_status"] for p in profiles}
        if len(states) != 1:
            raise ValueError("SMS nodes disagree on registration state")
        if operation == "register" and states != {"pending_registration"}:
            raise ValueError("registration must begin as pending")
        if expected_status == "registered" and states != {"registered"}:
            raise ValueError("registration confirmation requires registered profiles")
        if expected_status == "authenticated" and states == {"pending_registration"}:
            raise ValueError("pending registration cannot authenticate")
        if operation == "register" and enrollments != {request["round_id"]}:
            raise ValueError("registration acknowledgement batch mismatch")
        round_ = ChallengeRound(self.deployment.binding, username, next(iter(enrollments)),
                                self.deployment.credential_id, request["round_id"])
        if operation == "probe_tls":
            probes = [r["details"]["probe"] for r in responses]
            for result in probes:
                hex_digest(result["session_id"], "session_id")
                if (result["tls_handshake_completed"] is not True or result["authenticated_eof"] is not True
                        or result["application_plaintext_opened"] is not False or result["sms_sent"] is not False
                        or type(result["authenticated_response_bytes"]) is not int
                        or not 0 < result["authenticated_response_bytes"] <= 16384):
                    raise ValueError("SMS TLS probe evidence incomplete")
            if len({(p["session_id"], p["authenticated_response_bytes"]) for p in probes}) != 1:
                raise ValueError("SMS nodes disagree on TLS probe")
        if operation == "prepare_challenge":
            expected = preparation_summary(self.deployment, round_)
            for result in responses:
                fields(result["details"], ("profile", "preparation"), "preprocessing response")
                if result["details"]["preparation"] != expected:
                    raise ValueError("SMS preprocessing readiness mismatch")
        if operation in ("begin_challenge", "begin_prepared_challenge"):
            expected = round_.public_summary(self.deployment)
            for result in responses:
                fields(result["details"], ("profile", "challenge"), "challenge response")
                value = result["details"]["challenge"]
                if (value != expected or value["challenge_opened"] is not False or value["sms_sent"] is not False):
                    raise ValueError("SMS challenge binding or visibility mismatch")
        if operation in ("deliver_challenge", "verify_response"):
            key = "delivery" if operation == "deliver_challenge" else "verification"
            expected = (delivery_summary(self.deployment, round_) if key == "delivery" else
                        verification_summary(self.deployment, round_, expected_status in ("authenticated", "registered")))
            for result in responses:
                fields(result["details"], ("profile", key), "SMS action response")
                if result["details"][key] != expected:
                    raise ValueError("SMS action result binding mismatch")
        return dict(operation=operation, status=expected_status, party_count=len(responses),
            round_id=request["round_id"], authentication_complete=expected_status == "authenticated",
            registration_complete=expected_status == "registered", phone_ownership_verified=False, nodes=responses)

    def inspect(self, username):
        return self.collective("inspect", username)

    def stage_registration(self, username, phone, round_id=None):
        import re
        from .provision import split
        if not isinstance(phone, str) or re.fullmatch(r"\+[1-9][0-9]{6,14}", phone) is None:
            raise ValueError("invalid E.164 phone number")
        parts = split(phone, PHONE_BYTES, self.deployment.cluster.party_count)
        inputs = {p.id: part.hex() for p, part in zip(self.deployment.cluster.participants, parts)}
        return self.collective("register", username, round_id or secrets.token_hex(32), inputs)

    def prepare_tls(self, username, round_id=None):
        return self.collective("prepare_tls", username, round_id)

    def register(self, username, phone, round_id):
        """Stage shares and send one confirmation SMS; respond() completes enrollment.

        prepare_tls(username, round_id) must have finished before calling this.
        Registration deliberately uses the same challenge/delivery/response APIs.
        """
        hex_digest(round_id, "round_id")
        self.stage_registration(username, phone, round_id)
        return self.send_challenge(username, round_id)

    def probe_tls(self, username):
        self.inspect(username)
        return self.collective("probe_tls", username)

    def begin_challenge(self, username, round_id=None):
        self.inspect(username)
        return self.collective("begin_challenge", username, round_id)

    def deliver_challenge(self, username, round_id):
        hex_digest(round_id, "round_id")
        return self.collective("deliver_challenge", username, round_id)

    def send_challenge(self, username, round_id=None):
        prepared = self.begin_challenge(username, round_id)
        return self.deliver_challenge(username, prepared["round_id"])

    def respond(self, username, round_id, challenge_hex):
        """Recipient-side only. Send R_i to node i; never transmit C to any node."""
        challenge = bytes.fromhex(hex_digest(challenge_hex, "SMS challenge"))
        inspected = self.inspect(username)
        profile = inspected["nodes"][0]["details"]
        round_ = ChallengeRound(self.deployment.binding, username, profile["enrollment_id"], self.deployment.credential_id, round_id)
        session = round_.session(self.deployment)
        responses = {p.id: hmac.digest(challenge, response_message(session, p.index), "sha256").hex()
                     for p in self.deployment.cluster.participants}
        result = self.collective("verify_response", username, round_id, responses)
        expected = "registered" if profile["profile_status"] == "pending_registration" else "authenticated"
        if result["status"] not in (expected, "rejected"):
            raise ValueError("verification returned an unexpected registration/authentication result")
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run simulated SMS authentication: prepare, deliver, then verify recipient responses")
    parser.add_argument("operation", choices=("inspect", "probe-tls", "prepare-tls", "prepare-challenge",
        "begin-prepared-challenge", "register", "begin-challenge", "deliver-challenge", "send-challenge", "respond"))
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--username", required=True)
    parser.add_argument("--round-id", help="existing round for deliver-challenge/respond")
    parser.add_argument("--challenge-file", type=Path, help="recipient's 64-hex SMS challenge; otherwise prompt without echo")
    parser.add_argument("--phone-file", type=Path, help="phone number for register; otherwise prompt without echo")
    args = parser.parse_args(argv)
    try:
        client = Client(args.config)
        if args.operation in ("deliver-challenge", "respond", "register", "prepare-challenge", "begin-prepared-challenge"):
            hex_digest(args.round_id, "round_id")
        if args.operation == "respond":
            if args.challenge_file:
                with args.challenge_file.open(encoding="ascii") as source:
                    value = source.read(256).strip()
            else:
                value = getpass.getpass("SMS challenge (64 hex characters): ").strip()
            result = client.respond(args.username, args.round_id, value)
        elif args.operation == "prepare-tls":
            result = client.prepare_tls(args.username, args.round_id)
        elif args.operation in ("prepare-challenge", "begin-prepared-challenge"):
            result = client.collective(args.operation.replace("-", "_"), args.username, args.round_id)
        elif args.operation == "register":
            phone = args.phone_file.read_text().strip() if args.phone_file else getpass.getpass("Phone number: ").strip()
            result = client.register(args.username, phone, args.round_id)
        elif args.operation == "deliver-challenge":
            result = client.deliver_challenge(args.username, args.round_id)
        elif args.operation in ("begin-challenge", "send-challenge"):
            result = (client.begin_challenge if args.operation == "begin-challenge" else client.send_challenge)(args.username, args.round_id)
        else:
            result = {"inspect": client.inspect, "probe-tls": client.probe_tls,
                      "begin-challenge": client.begin_challenge, "send-challenge": client.send_challenge}[args.operation](args.username)
        print(json.dumps(result, indent=2))
        return 3 if result["status"] == "rejected" else 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("SMS client failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
