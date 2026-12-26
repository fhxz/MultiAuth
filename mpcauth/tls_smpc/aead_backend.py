"""Real N-party AES/GCM, using registered local keys and gated plaintext output."""

import argparse
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from .aead import AEAD_PROTOCOL, AES128_BLOCK, GCM_ENCRYPT, GCM_DECRYPT, AeadRequest, AeadResult
from . import aead_state
from .config import fields, load_cluster, load_json, load_node
from .contracts import hex_digest
from .errors import ConfigurationError, ContractError, SessionAbortedError
from .native_backend import NativeBackend, canonical_json, default_binary, load_session, node_lock, write_new_json
from .native_transport import EMPPortMap

RESULT_PREFIX = "TLS_SMPC_AEAD_RESULT "


def parse_result(stdout, code, plan, operation, job_id):
    if code != 0:
        raise SessionAbortedError("native AEAD failed or authentication was rejected ({})".format(code))
    lines = [line[len(RESULT_PREFIX):] for line in stdout.splitlines() if line.startswith(RESULT_PREFIX)]
    if len(lines) != 1:
        raise SessionAbortedError("missing or ambiguous AEAD result")
    try:
        value = json.loads(lines[0])
    except ValueError as exc:
        raise SessionAbortedError("invalid AEAD result JSON") from exc
    expected = dict(plan, job_id=job_id, session_id=operation.session_id, operation_id=operation.operation_id,
                    participant_id=operation.participant_id, status="completed")
    outputs = {"ciphertext_hex": len(operation.data), "tag_hex": 16} if operation.mode == GCM_ENCRYPT else {"share_hex": len(operation.data)}
    if (not isinstance(value, dict) or set(value) != set(expected) | set(outputs)
            or any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items())
            or any(not isinstance(value[k], str) or re.fullmatch(r"[0-9a-f]{%d}" % (2*n), value[k]) is None
                   for k, n in outputs.items())):
        raise SessionAbortedError("AEAD result binding/length/visibility mismatch")
    return value


class NativeAeadBackend(NativeBackend):
    def import_key(self, cluster, local, key_id, local_share, purpose="gcm"):
        """Provision once per key; do not give the participant anyone else's share."""
        local.validate_for(cluster)
        if self.description["party_count"] != cluster.party_count:
            raise ConfigurationError("AEAD binary participant count mismatch")
        with node_lock(local) as root:
            return aead_state.import_key(root, cluster, local.participant_id, key_id, local_share, purpose)

    def plan(self, operation):
        if not isinstance(operation, AeadRequest):
            raise ContractError("expected AeadRequest")
        try:
            value = json.loads(self._plan_text("--aead-plan", operation.public_descriptor()))
            fields(value, ("protocol", "party_count", "mode", "circuit_digest", "input_bits", "output_bytes",
                           "public_bits", "tag_check", "gate_count", "and_count", "tls_session_available")
                   + (("input_check",) if operation.online_public else ()), "AEAD plan")
            public_bits = 8*(len(operation.data)+16) if operation.mode == GCM_ENCRYPT else int(operation.mode == GCM_DECRYPT)
            expected = dict(protocol=AEAD_PROTOCOL, party_count=self.description["party_count"], mode=operation.mode,
                input_bits=self.description["party_count"]*8*(16+(len(operation.data) if operation.secret else 0)
                    +(len(operation.online_public_bytes()) if operation.online_public else 0)),
                output_bytes=len(operation.data)+(16 if operation.mode == GCM_ENCRYPT else 0),
                public_bits=public_bits+int(operation.online_public), tag_check=operation.mode == GCM_DECRYPT, tls_session_available=False)
            if operation.online_public:
                expected["input_check"] = True
            if (any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items())
                    or type(value["gate_count"]) is not int or not 1 <= value["gate_count"] <= 8000000
                    or type(value["and_count"]) is not int or not 1 <= value["and_count"] <= value["gate_count"]):
                raise ConfigurationError("incompatible AEAD circuit plan")
            hex_digest(value["circuit_digest"], "circuit_digest")
            return value
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ConfigurationError("cannot prepare AEAD circuit; rebuild binary or check limits") from exc

    def compute(self, session, local, transport, operation):
        local.validate_for(session.cluster)
        if not isinstance(operation, AeadRequest):
            raise ContractError("expected AeadRequest")
        operation.validate_for(session, local.participant_id)
        if self.description["party_count"] != session.cluster.party_count:
            raise ConfigurationError("AEAD binary participant count mismatch")
        if not isinstance(transport, EMPPortMap) or transport.cluster != session.cluster:
            raise ConfigurationError("AEAD transport cluster mismatch")
        for path in (local.peer_ca_file, local.cert_file, local.key_file):
            if not path.is_file():
                raise ConfigurationError("missing peer TLS credentials")
        with self._lock:
            if self._running:
                raise ContractError("AEAD backend is busy")
            if self._cancelled:
                raise SessionAbortedError("backend was cancelled; create a new instance")
            self._running = True
        try:
            plan = self.plan(operation)
            public = dict(protocol=AEAD_PROTOCOL, session=session.to_dict(), session_id=session.session_id,
                transport=transport.to_dict(), circuit_digest=plan["circuit_digest"],
                operation=operation.public_descriptor(), operation_id=operation.operation_id)
            with node_lock(local) as root:
                key = aead_state.load_key(root, session.cluster, local.participant_id, operation.key_id,
                                          "aes-block" if operation.mode == AES128_BLOCK else "gcm")
                if operation.mode == GCM_ENCRYPT:
                    aead_state.reserve_nonce(root, operation.key_id, operation.nonce, operation.operation_id)
                value = self._execute(root, session, local, public,
                    dict(key_share=key.hex(), data_share=operation.data.hex() if operation.secret else ""), "--aead",
                    ("native-aead", session.session_id, str(operation.sequence)),
                    lambda stdout, code, job_id: parse_result(stdout, code, plan, operation, job_id),
                    dict(operation_id=operation.operation_id))
            if operation.mode == GCM_ENCRYPT:
                result = AeadResult(operation.operation_id, local.participant_id, operation.mode,
                    ciphertext=bytes.fromhex(value["ciphertext_hex"]), tag=bytes.fromhex(value["tag_hex"]))
            else:
                result = AeadResult(operation.operation_id, local.participant_id, operation.mode,
                                    share=bytes.fromhex(value["share_hex"]))
            return result.validate_for(operation)
        finally:
            with self._lock:
                self._running = False


def load_operation(path, input_path, session, participant_id):
    public, private = load_json(path), load_json(input_path)
    fields(public, ("protocol", "session_id", "sequence", "key_id", "mode", "data_kind", "data_bytes",
                    "data_hex", "nonce_hex", "aad_hex", "tag_hex"), "AEAD operation")
    fields(private, ("data_share",), "AEAD private input")
    for value in (private["data_share"], public["data_hex"], public["nonce_hex"], public["aad_hex"], public["tag_hex"]):
        if not isinstance(value, str) or re.fullmatch(r"(?:[0-9a-f]{2})*", value) is None:
            raise ContractError("invalid AEAD byte encoding")
    secret = public["data_kind"] == "secret"
    if not secret and private["data_share"]:
        raise ContractError("public data cannot include a private share")
    operation = AeadRequest(public["session_id"], participant_id, public["sequence"], public["key_id"], public["mode"],
        bytes.fromhex(private["data_share"] if secret else public["data_hex"]), secret,
        bytes.fromhex(public["nonce_hex"]), bytes.fromhex(public["aad_hex"]), bytes.fromhex(public["tag_hex"]))
    if canonical_json(operation.public_descriptor()) != canonical_json(public):
        raise ContractError("AEAD descriptor/input mismatch")
    return operation.validate_for(session, participant_id)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local-key AES/GCM MPC; no external TLS session")
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("import-key")
    run = commands.add_parser("compute")
    for sub in (provision, run):
        sub.add_argument("--config", required=True, type=Path)
        sub.add_argument("--node-config", required=True, type=Path)
        sub.add_argument("--binary", type=Path)
    provision.add_argument("--key-id", required=True)
    provision.add_argument("--key-file", required=True, type=Path)
    provision.add_argument("--purpose", choices=("gcm", "aes-block"), default="gcm")
    for name in ("session-file", "transport-file", "operation-file", "input-file", "output-file"):
        run.add_argument("--"+name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        cluster = load_cluster(args.config)
        local = load_node(args.node_config, cluster)
        backend = NativeAeadBackend(args.binary or default_binary(cluster.party_count))
        if args.command == "import-key":
            value = load_json(args.key_file)
            fields(value, ("key_share",), "local AES key")
            if not isinstance(value["key_share"], str) or re.fullmatch(r"[0-9a-f]{32}", value["key_share"]) is None:
                raise ContractError("invalid local AES key")
            backend.import_key(cluster, local, args.key_id, bytes.fromhex(value["key_share"]), args.purpose)
            print(json.dumps(dict(status="imported", key_id=args.key_id, participant_id=local.participant_id)))
            return 0
        if args.output_file.exists():
            raise ContractError("output file already exists")
        session = load_session(args.session_file, cluster)
        transport = EMPPortMap.from_dict(load_json(args.transport_file), cluster)
        operation = load_operation(args.operation_file, args.input_file, session, local.participant_id)
        result = backend.compute(session, local, transport, operation)
        output = dict(operation_id=result.operation_id, participant_id=result.participant_id, mode=result.mode)
        if result.mode == GCM_ENCRYPT:
            output.update(ciphertext_hex=result.ciphertext.hex(), tag_hex=result.tag.hex())
        else:
            output.update(share_hex=result.share.hex())
        write_new_json(args.output_file, output)
        print(json.dumps(dict(status="completed", operation_id=result.operation_id, mode=result.mode,
                             participant_id=result.participant_id, tls_session_available=False)))
        return 0
    except (OSError, ValueError, TypeError, sqlite3.Error, SessionAbortedError) as exc:
        print("AEAD operation failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
