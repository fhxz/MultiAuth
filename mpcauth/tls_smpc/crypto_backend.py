"""Native crypto with explicit local-share or recipient-only output contracts."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from .config import fields, load_cluster, load_json, load_node
from .contracts import LocalShare, PublicBytes, hex_digest
from .crypto import CRYPTO_PROTOCOL, CryptoRequest, CryptoResult, PrivateCryptoRequest, PrivateCryptoResult, PublicEqualityRequest, PublicEqualityResult, PrivateBatchRequest, PrivateBatchResult
from .errors import ConfigurationError, ContractError, SessionAbortedError
from .native_backend import NativeBackend, canonical_json, default_binary, load_session, node_lock, write_new_json
from .native_transport import EMPPortMap

RESULT_PREFIX = "TLS_SMPC_CRYPTO_RESULT "


def parse_crypto_result(stdout, code, plan, session, operation, job_id):
    if code != 0:
        raise SessionAbortedError("native crypto exited unsuccessfully ({})".format(code))
    lines = [line[len(RESULT_PREFIX):] for line in stdout.splitlines() if line.startswith(RESULT_PREFIX)]
    if len(lines) != 1:
        raise SessionAbortedError("missing or ambiguous crypto result")
    try:
        value = json.loads(lines[0])
    except ValueError as exc:
        raise SessionAbortedError("invalid crypto result JSON") from exc
    expected = dict(plan, job_id=job_id, session_id=session.session_id,
                    operation_id=operation.operation_id, participant_id=operation.participant_id, status="completed")
    private = isinstance(operation, (PrivateCryptoRequest, PrivateBatchRequest))
    field = "public_hex" if isinstance(operation, PublicEqualityRequest) else "private_hex" if private else "share_hex"
    size = 32 if isinstance(operation, PrivateBatchRequest) else operation.output_bytes
    if isinstance(operation, PrivateCryptoRequest) and session.cluster.participant(operation.participant_id).index != operation.recipient_index:
        size = 0
    if (not isinstance(value, dict) or set(value) != set(expected) | {field}
            or any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items())
            or not isinstance(value[field], str)
            or re.fullmatch(r"[0-9a-f]{%d}" % (2*size), value[field]) is None):
        raise SessionAbortedError("crypto result binding/length mismatch")
    return value


class NativeCryptoBackend(NativeBackend):
    """Shares the native lifecycle; recipient plaintext never enters public logs."""

    def plan(self, operation):
        if not isinstance(operation, CryptoRequest):
            raise ContractError("expected a validated CryptoRequest")
        try:
            value = json.loads(self._plan_text("--crypto-plan", operation.public_descriptor()))
            private = isinstance(operation, (PrivateCryptoRequest, PrivateBatchRequest))
            names = ("protocol", "party_count", "circuit_digest", "input_bits", "output_bytes",
                     "gate_count", "and_count", "tls_session_available")
            fields(value, names + (("output_party",) if private or isinstance(operation, PublicEqualityRequest) else ()), "crypto plan")
            local_bytes = len(operation.key.data) + (len(operation.data.data) if isinstance(operation.data, LocalShare) else 0)
            expected = dict(protocol=CRYPTO_PROTOCOL, party_count=self.description["party_count"],
                            input_bits=8*local_bytes*self.description["party_count"],
                            output_bytes=operation.output_bytes, tls_session_available=False)
            if isinstance(operation, PublicEqualityRequest):
                expected["output_party"] = 0
            if private:
                expected["output_party"] = -2 if isinstance(operation, PrivateBatchRequest) else operation.recipient_index
            if (any(type(value[k]) is not type(v) or value[k] != v for k, v in expected.items())
                    or type(value["gate_count"]) is not int or not 1 <= value["gate_count"] <= 4000000
                    or type(value["and_count"]) is not int or not 1 <= value["and_count"] <= value["gate_count"]):
                raise ConfigurationError("invalid native crypto plan")
            hex_digest(value["circuit_digest"], "circuit_digest")
            return value
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ConfigurationError("cannot prepare native crypto circuit; rebuild binary or check limits") from exc

    def compute(self, session, local, transport, operation):
        local.validate_for(session.cluster)
        if not isinstance(operation, CryptoRequest):
            raise ContractError("expected a validated CryptoRequest")
        operation.validate_for(session, local.participant_id)
        if self.description["party_count"] != session.cluster.party_count:
            raise ConfigurationError("native binary participant count mismatch")
        if not isinstance(transport, EMPPortMap) or transport.cluster != session.cluster:
            raise ConfigurationError("crypto transport belongs to another cluster")
        for path in (local.peer_ca_file, local.cert_file, local.key_file):
            if not path.is_file():
                raise ConfigurationError("missing local peer TLS credential file")
        with self._lock:
            if self._running:
                raise ContractError("native backend is already running")
            if self._cancelled:
                raise SessionAbortedError("backend was cancelled; create a new instance")
            self._running = True
        try:
            plan = self.plan(operation)
            public = dict(protocol=CRYPTO_PROTOCOL, session=session.to_dict(), session_id=session.session_id,
                transport=transport.to_dict(), circuit_digest=plan["circuit_digest"],
                operation=operation.public_descriptor(), operation_id=operation.operation_id)
            private = dict(key_share=operation.key.data.hex(),
                data_share=operation.data.data.hex() if isinstance(operation.data, LocalShare) else "")
            with node_lock(local) as root:
                value = self._execute(root, session, local, public, private, "--crypto",
                    ("native-crypto", session.session_id, str(operation.sequence)),
                    lambda stdout, code, job_id: parse_crypto_result(stdout, code, plan, session, operation, job_id),
                    dict(operation_id=operation.operation_id))
            if isinstance(operation, PublicEqualityRequest):
                return PublicEqualityResult.parse(operation, value["public_hex"])
            if isinstance(operation, PrivateBatchRequest):
                return PrivateBatchResult(operation.operation_id, local.participant_id,
                    bytes.fromhex(value["private_hex"])).validate_for(operation)
            if isinstance(operation, PrivateCryptoRequest):
                return PrivateCryptoResult(operation.operation_id, local.participant_id, operation.recipient_index,
                    bytes.fromhex(value["private_hex"])).validate_for(operation, session)
            return CryptoResult(operation.operation_id, local.participant_id,
                                bytes.fromhex(value["share_hex"])).validate_for(operation)
        finally:
            with self._lock:
                self._running = False


def load_operation(path, input_path, session, participant_id):
    """Load agreed public operation separately from this node's private bytes."""
    descriptor, private = load_json(path), load_json(input_path)
    fields(descriptor, ("protocol", "session_id", "sequence", "algorithm", "key_slot", "key_bytes",
        "data_kind", "data_bytes", "data_slot", "data_hex", "label_hex", "output_bytes", "output"), "crypto operation")
    fields(private, ("key_share", "data_share"), "local crypto input")
    for key in private:
        if not isinstance(private[key], str) or re.fullmatch(r"(?:[0-9a-f]{2})*", private[key]) is None:
            raise ContractError("invalid local crypto input encoding")
    key = LocalShare(descriptor["key_slot"], bytes.fromhex(private["key_share"]))
    if descriptor["data_kind"] == "secret":
        data = LocalShare(descriptor["data_slot"], bytes.fromhex(private["data_share"]))
    elif descriptor["data_kind"] == "public" and private["data_share"] == "":
        data = PublicBytes(bytes.fromhex(descriptor["data_hex"]))
    else:
        raise ContractError("invalid crypto data visibility/input")
    operation = CryptoRequest(descriptor["session_id"], participant_id, descriptor["sequence"],
        descriptor["algorithm"], key, data, bytes.fromhex(descriptor["label_hex"]), descriptor["output_bytes"])
    if canonical_json(operation.public_descriptor()) != canonical_json(descriptor):
        raise ContractError("private input lengths or descriptor differ from agreed operation")
    return operation.validate_for(session, participant_id)


def main(argv=None):
    parser = argparse.ArgumentParser(description="N-party HMAC/PRF; local output share goes to a private file")
    for name in ("config", "node-config", "session-file", "transport-file", "operation-file", "input-file", "output-file"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--binary", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.output_file.exists():
            raise ContractError("output file already exists")
        cluster = load_cluster(args.config)
        local = load_node(args.node_config, cluster)
        session = load_session(args.session_file, cluster)
        transport = EMPPortMap.from_dict(load_json(args.transport_file), cluster)
        operation = load_operation(args.operation_file, args.input_file, session, local.participant_id)
        result = NativeCryptoBackend(args.binary or default_binary(cluster.party_count)).compute(session, local, transport, operation)
        write_new_json(args.output_file, dict(operation_id=result.operation_id, participant_id=result.participant_id,
                                             share_hex=result.share.hex()))
        print(json.dumps(dict(status="completed", operation_id=result.operation_id,
                             participant_id=result.participant_id, output_bytes=len(result.share), tls_session_available=False)))
        return 0
    except (OSError, ValueError, TypeError, SessionAbortedError) as exc:
        # Do not echo JSON/type/hex parser details that might contain secret bytes.
        print("crypto operation failed ({})".format(type(exc).__name__), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
