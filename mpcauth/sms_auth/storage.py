"""Node-owned secret files. There is intentionally no share reconstruction API."""

from dataclasses import dataclass, field
import fcntl
import json
import os
from pathlib import Path
import re
import stat

from tls_smpc.config import _unique_object, fields, identifier
from tls_smpc.contracts import LocalShare, hex_digest
from tls_smpc.native_backend import write_new_json

PHONE_BYTES = 17  # secret length octet + 16 ASCII bytes, padded with zero
API_KEY_BYTES = 129  # secret length octet + 128 ASCII bytes, padded with zero
ENCODING = "length-u8-ascii-zero-pad/v1"


def read_private(path):
    fd = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 16384:
            raise ValueError("local SMS secret must be a private bounded regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as source:
            fd = None
            return json.load(source, object_pairs_hook=_unique_object)
    except (OSError, ValueError) as exc:
        raise ValueError("cannot read local SMS secret record") from None
    finally:
        if fd is not None:
            os.close(fd)


def share(value, length, slot):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{%d}" % (2*length), value) is None:
        raise ValueError("invalid local SMS share encoding")
    return LocalShare(slot, bytes.fromhex(value))


@dataclass(frozen=True)
class LocalProfile:
    username: str
    enrollment_id: str
    credential_id: str
    participant_id: str
    deployment_digest: str
    phone: LocalShare = field(repr=False)
    api_key: LocalShare = field(repr=False)
    profile_status: str = "experiment_preprovisioned"

    def public_summary(self):
        return dict(username=self.username, enrollment_id=self.enrollment_id, credential_id=self.credential_id,
            participant_id=self.participant_id, deployment_digest=self.deployment_digest,
            profile_status=self.profile_status, phone_ownership_verified=False,
            phone_share_bytes=PHONE_BYTES, api_key_share_bytes=API_KEY_BYTES, encoding=ENCODING)


class Store:
    def __init__(self, root, deployment, participant_id):
        self.root, self.deployment, self.participant_id = Path(root), deployment, participant_id
        deployment.cluster.participant(participant_id)
        if not self.root.is_dir() or self.root.stat().st_mode & 0o077:
            raise ValueError("SMS store must be a private provisioned directory")
        self._lease = None

    def acquire(self):
        fd = os.open(self.root/"service.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self._lease is not None:
                raise ValueError("store lease already acquired")
            self._lease = fd
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        if self._lease is not None:
            os.close(self._lease)
            self._lease = None

    def load(self, username):
        identifier(username, "username")
        profile = read_private(self.root/"profiles"/(username+".json"))
        credential = read_private(self.root/"credentials"/(self.deployment.credential_id+".json"))
        fields(profile, ("schema", "deployment_digest", "participant_id", "username", "enrollment_id",
                         "credential_id", "encoding", "phone_share"), "local profile")
        fields(credential, ("schema", "deployment_digest", "participant_id", "credential_id", "encoding", "api_key_share"), "local credential")
        if profile["schema"] not in ("sms-auth-profile/v1", "sms-auth-profile/v2") or credential["schema"] != "sms-auth-credential/v1":
            raise ValueError("unsupported SMS record schema")
        for value in (profile, credential):
            if (value["deployment_digest"] != self.deployment.binding or value["participant_id"] != self.participant_id
                    or value["credential_id"] != self.deployment.credential_id or value["encoding"] != ENCODING):
                raise ValueError("SMS record deployment, node or encoding mismatch")
        if profile["username"] != username:
            raise ValueError("SMS profile username mismatch")
        hex_digest(profile["enrollment_id"], "enrollment_id")
        status = "experiment_preprovisioned"
        if profile["schema"] == "sms-auth-profile/v2":
            status = "pending_registration"
            marker = self.root/"registrations"/(profile["enrollment_id"]+".json")
            if marker.exists():
                confirmation = read_private(marker)
                round_id = hex_digest(confirmation["round_id"], "round_id")
                expected = dict(schema="sms-registration-confirmation/v1", username=username,
                    enrollment_id=profile["enrollment_id"], deployment_digest=self.deployment.binding,
                    participant_id=self.participant_id, round_id=round_id)
                if confirmation != expected:
                    raise ValueError("registration confirmation binding mismatch")
                result = read_private(self.root/"rounds"/round_id/"verification-result.json")
                if (result["status"] != "registered" or result["username"] != username
                        or result["round_id"] != round_id or result["participant_id"] != self.participant_id
                        or result["details"]["profile"]["enrollment_id"] != profile["enrollment_id"]
                        or result["details"]["verification"]["accepted"] is not True):
                    raise ValueError("registration requires successful collective SMS verification")
                status = "registered"
        return LocalProfile(username, profile["enrollment_id"], profile["credential_id"], self.participant_id,
            self.deployment.binding, share(profile["phone_share"], PHONE_BYTES, "sms-phone"),
            share(credential["api_key_share"], API_KEY_BYTES, "sms-api-key"), status)

    def register(self, username, enrollment_id, phone_share):
        """Stage phone shares only; confirmation through verify_response is required."""
        identifier(username, "username")
        hex_digest(enrollment_id, "enrollment_id")
        share(phone_share, PHONE_BYTES, "sms-phone")
        write_new_json(self.root/"profiles"/(username+".json"), dict(schema="sms-auth-profile/v2",
            deployment_digest=self.deployment.binding, participant_id=self.participant_id,
            credential_id=self.deployment.credential_id, encoding=ENCODING,
            username=username, enrollment_id=enrollment_id, phone_share=phone_share))
        return self.load(username)

    def confirm_registration(self, profile, round_id):
        if profile.profile_status != "pending_registration":
            raise ValueError("registration is not pending")
        parent = self.root/"registrations"
        parent.mkdir(mode=0o700, exist_ok=True)
        # The caller publishes the successful collective verification first.
        result = read_private(self.root/"rounds"/hex_digest(round_id, "round_id")/"verification-result.json")
        if (result["status"] != "registered" or result["details"]["verification"]["accepted"] is not True
                or result["username"] != profile.username or result["round_id"] != round_id
                or result["details"]["profile"]["enrollment_id"] != profile.enrollment_id):
            raise ValueError("missing registration proof")
        write_new_json(parent/(profile.enrollment_id+".json"), dict(schema="sms-registration-confirmation/v1",
            username=profile.username, enrollment_id=profile.enrollment_id,
            deployment_digest=self.deployment.binding, participant_id=self.participant_id, round_id=round_id))
        return self.load(profile.username)

    def reserve(self, request):
        round_id = hex_digest(request["round_id"], "round_id")
        parent = self.root/"rounds"
        parent.mkdir(mode=0o700, exist_ok=True)
        run = parent/round_id
        run.mkdir(mode=0o700, exist_ok=False)
        write_new_json(run/"started.json", request)
        return run

    def save_challenge(self, private):
        from .challenge import LocalChallenge
        if not isinstance(private, LocalChallenge) or private.participant_id != self.participant_id:
            raise ValueError("challenge state belongs to another node")
        private.round.session(self.deployment)
        run = self.root/"rounds"/private.round.round_id
        started = read_private(run/"started.json")
        if (started["operation"] not in ("begin_challenge", "begin_prepared_challenge") or started["username"] != private.round.username
                or started["round_id"] != private.round.round_id or started["deployment_digest"] != self.deployment.binding):
            raise ValueError("challenge state differs from reserved request")
        write_new_json(run/"challenge-private.json", dict(schema="sms-local-challenge/v1",
            round=private.round.to_dict(), participant_id=self.participant_id,
            challenge_share=private.challenge_share.hex(), expected_response=private.expected_response.hex()))

    def load_challenge(self, round_id):
        """Local-only API. Incomplete/failed rounds never yield usable pending state."""
        from .challenge import ChallengeRound, LocalChallenge
        from .protocol import validate_request, validate_response
        run = self.root/"rounds"/hex_digest(round_id, "round_id")
        if (run/"verification-started.json").exists():
            raise ValueError("challenge round already consumed by verification")
        started = validate_request(read_private(run/"started.json"), self.deployment)
        result = validate_response(read_private(run/"result.json"), started, self.participant_id)
        if started["operation"] not in ("begin_challenge", "begin_prepared_challenge") or started["round_id"] != round_id or result["status"] != "awaiting_response":
            raise ValueError("challenge round is not awaiting response")
        value = read_private(run/"challenge-private.json")
        fields(value, ("schema", "round", "participant_id", "challenge_share", "expected_response"), "local challenge")
        if value["schema"] != "sms-local-challenge/v1" or value["participant_id"] != self.participant_id:
            raise ValueError("challenge state node/schema mismatch")
        round_ = ChallengeRound.from_dict(value["round"])
        profile = self.load(started["username"])
        expected = ChallengeRound.for_profile(self.deployment, profile, round_id)
        if (round_ != expected or result["details"] != dict(profile=profile.public_summary(),
                challenge=round_.public_summary(self.deployment))):
            raise ValueError("challenge state public binding mismatch")
        return LocalChallenge(round_, self.participant_id, share(value["challenge_share"], 32, "challenge").data,
                              share(value["expected_response"], 32, "response").data)

    def reserve_action(self, request):
        """Exclusive once-only delivery/verification. Never persist submitted responses."""
        operation = request["operation"]
        if operation not in ("deliver_challenge", "verify_response"):
            raise ValueError("unsupported challenge action")
        run = self.root/"rounds"/hex_digest(request["round_id"], "round_id")
        name = "delivery" if operation == "deliver_challenge" else "verification"
        write_new_json(run/(name+"-started.json"), {k: v for k, v in request.items() if k != "response_hex"})
        return run/(name+"-result.json")

    def require_delivery(self, private):
        from .delivery import delivery_summary
        from .protocol import validate_request, validate_response
        run = self.root/"rounds"/private.round.round_id
        started = validate_request(read_private(run/"delivery-started.json"), self.deployment)
        result = validate_response(read_private(run/"delivery-result.json"), started, self.participant_id)
        profile = self.load(private.round.username)
        if (started["operation"] != "deliver_challenge" or started["round_id"] != private.round.round_id
                or started["username"] != private.round.username or result["status"] != "delivered"
                or result["details"] != dict(profile=profile.public_summary(), delivery=delivery_summary(self.deployment, private.round))):
            raise ValueError("SMS delivery is not confirmed for this round")

    def discard_challenge(self, round_id):
        # A persisted verification-started marker already prevents reuse after a crash.
        path = self.root/"rounds"/hex_digest(round_id, "round_id")/"challenge-private.json"
        path.unlink(missing_ok=True)
