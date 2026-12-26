"""The user process for registration and authentication over direct TLS links."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import secrets
import socket
import ssl
import sys
import time
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from .protocol import (
    PROTOCOL_VERSION,
    DEFAULT_CONFIG,
    DEFAULT_CLIENT_CONFIG,
    DEFAULT_RUNTIME,
    MAX_MESSAGE_BYTES,
    ProtocolError,
    decode_json_line,
    encode_json_line,
    load_cluster,
    load_client_config,
    validate_source_conflicts,
    validate_username,
    validate_identifier,
    write_json_atomic,
    mpc_listen_ports,
    public_topology,
)
from .user_process import Credential, UserProcess, UserProcessError
from .console import PhaseLog, emit, print_measurements, print_shares


CREDENTIAL_SCHEMA = "paper-auth-user-credential/v1"


def load_network_config(config_path: Path, client_path: Optional[Path] = None):
    cluster = load_cluster(config_path)
    # Explicit client configuration wins. Keep older generated demo configs working.
    if client_path is not None:
        source_path = str(client_path.resolve())
        cluster["client"] = load_client_config(client_path)
    elif "client" in cluster:
        source_path = str(config_path.resolve()) + " (legacy client field)"
    else:
        source_path = str(DEFAULT_CLIENT_CONFIG)
        cluster["client"] = load_client_config(DEFAULT_CLIENT_CONFIG)
    validate_source_conflicts(cluster["client"], cluster["servers"])
    return cluster, source_path


def network_summary(cluster, config_path, source_path):
    return {"server_config": str(config_path.resolve()), "client_config": source_path,
            "client_endpoint": cluster["client"],
            "servers": [{**server, "mpc_listen_ports": mpc_listen_ports(cluster, server)}
                        for server in cluster["servers"]]}


def encode_secret(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def decode_secret(value: object, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise ProtocolError("{} must be base64 text".format(field_name))
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ProtocolError("{} is not valid base64".format(field_name)) from exc
    if not decoded:
        raise ProtocolError("{} must not be empty".format(field_name))
    return decoded


def create_random_credential(path: Path, question_bytes: int, answer_bytes: int) -> None:
    if path.exists():
        raise ProtocolError("credential file already exists: {}".format(path))
    if question_bytes < 1 or answer_bytes < 1:
        raise ProtocolError("random credential lengths must be positive")
    write_json_atomic(
        path,
        {
            "schema": CREDENTIAL_SCHEMA,
            "question_b64": encode_secret(secrets.token_bytes(question_bytes)),
            "answer_b64": encode_secret(secrets.token_bytes(answer_bytes)),
        },
        mode=0o600,
    )


def load_credential(path: Path) -> Credential:
    try:
        content = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProtocolError("cannot read credential file: {}".format(path)) from exc
    if not isinstance(content, dict) or content.get("schema") != CREDENTIAL_SCHEMA:
        raise ProtocolError("unsupported user credential file")
    return Credential(
        question=decode_secret(content.get("question_b64"), "question_b64"),
        answer=decode_secret(content.get("answer_b64"), "answer_b64"),
    )


def request_server(
    endpoint: Mapping[str, object], context: ssl.SSLContext, message: Mapping[str, object], timeout: float,
    source: Mapping[str, object],
) -> Dict[str, object]:
    host = endpoint["host"]
    port = endpoint["port"]
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw_socket:
        # Multiple destinations can share a source endpoint; the TCP 4-tuples
        # remain distinct. Never silently fall back to an ephemeral port.
        raw_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw_socket.settimeout(timeout)
        raw_socket.bind((source["host"], source["port"]))
        raw_socket.connect((host, port))
        with context.wrap_socket(raw_socket, server_hostname=endpoint["tls_server_name"]) as tls_socket:
            payload = encode_json_line(message)
            tls_socket.sendall(payload)
            with tls_socket.makefile("rb") as stream:
                line = stream.readline(MAX_MESSAGE_BYTES + 1)
                response = decode_json_line(line)
    if response.get("version") != PROTOCOL_VERSION or response.get("ok") is not True:
        raise ProtocolError("{} rejected request: {}".format(endpoint["server_id"], response.get("error", "unknown error")))
    if response.get("server_id") != endpoint["server_id"]:
        raise ProtocolError("response server identity does not match endpoint")
    for field in ("credential_id", "enrollment_id", "round_id"):
        if field in message and response.get(field) != message[field]:
            raise ProtocolError("response {} does not match request".format(field))
    return response


def distribute(
    cluster: Mapping[str, object], ca_file: Path, messages: Sequence[Mapping[str, object]], timeout: float
) -> List[Dict[str, object]]:
    servers = cluster["servers"]
    if len(servers) != len(messages):
        raise ProtocolError("message count does not match server count")
    context = ssl.create_default_context(cafile=str(ca_file))
    results: List[Optional[Dict[str, object]]] = [None] * len(servers)
    with ThreadPoolExecutor(max_workers=len(servers)) as executor:
        futures = {
            executor.submit(request_server, endpoint, context, message, timeout, cluster["client"]): index
            for index, (endpoint, message) in enumerate(zip(servers, messages))
        }
        for future in as_completed(futures):
            index = futures[future]
            results[index] = future.result()
    return [result for result in results if result is not None]


def prepare_messages(
    operation: str,
    username: str,
    credential_id: str,
    credential: Credential,
    server_count: int,
    round_id: Optional[str] = None,
    enrollment_id: Optional[str] = None,
) -> Tuple[List[Dict[str, object]], Dict[str, object]]:
    validate_username(username)
    validate_identifier(credential_id, "credential_id")
    if operation == "enroll" and enrollment_id is None:
        enrollment_id = "enroll_" + secrets.token_hex(16)
    validate_identifier(enrollment_id, "enrollment_id")
    if operation == "authenticate":
        validate_identifier(round_id, "round_id")
    user = UserProcess(username, credential)
    metadata = {"server_count": server_count, "enrollment_id": enrollment_id}
    if operation == "enroll":
        start = time.perf_counter_ns()
        shared = user.prepare_shares(server_count)
        metadata["registration_compute_ns"] = time.perf_counter_ns() - start
    else:
        shared = user.prepare_shares(server_count)
    messages: List[Dict[str, object]] = []
    for question_share, answer_share in zip(shared.question_hash_shares, shared.answer_hash_shares):
        message: Dict[str, object] = {
            "version": PROTOCOL_VERSION,
            "operation": operation,
            "username": username,
            "credential_id": credential_id,
            "enrollment_id": enrollment_id,
            "question_hash_share_b64": base64.b64encode(question_share).decode("ascii"),
            "answer_hash_share_b64": base64.b64encode(answer_share).decode("ascii"),
        }
        if round_id is not None:
            message["round_id"] = round_id
        messages.append(message)
    # Deliberately do not return q, a, H(q), or H(a) to callers or logs.
    return messages, metadata


def summarize_authentication(responses):
    if (not responses or any(r.get("status") != "completed" or type(r.get("accepted")) is not bool
                             for r in responses)):
        return "aborted", None
    for field in ("job_id", "round_id", "enrollment_id", "circuit_digest"):
        if not responses[0].get(field) or len({r.get(field) for r in responses}) != 1:
            return "aborted", None
    if len({r["accepted"] for r in responses}) != 1:
        return "aborted", None
    accepted = responses[0]["accepted"]
    return ("accepted" if accepted else "rejected"), accepted


def parser() -> argparse.ArgumentParser:
    command_parser = argparse.ArgumentParser(description="Run the paper_auth user process.")
    commands = command_parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create-random-credential", help="create a local q,a test credential")
    create.add_argument("--output", default=DEFAULT_RUNTIME / "alice.credential.json", type=Path)
    create.add_argument("--question-bytes", default=32, type=int)
    create.add_argument("--answer-bytes", default=32, type=int)

    show = commands.add_parser("show-network", help="show configuration paths and endpoints without connecting")
    show.add_argument("--config", default=DEFAULT_CONFIG, type=Path)
    show.add_argument("--client-config", type=Path)

    for name, help_text in (
        ("enroll", "hash and split q,a, then send one share pair to every server"),
        ("authenticate", "freshly split q,a and send one candidate share pair to every server"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--config", default=DEFAULT_CONFIG, type=Path)
        command.add_argument("--client-config", type=Path,
                             help="user source IP/port file (default: config/client.json; legacy embedded client supported)")
        command.add_argument("--ca-file", default=DEFAULT_RUNTIME / "certs" / "ca.pem", type=Path)
        command.add_argument("--credential-file", default=DEFAULT_RUNTIME / "alice.credential.json", type=Path)
        command.add_argument("--username", required=True)
        command.add_argument("--credential-id", required=True)
        command.add_argument("--timeout", default=180.0, type=float)
        command.add_argument("--receipt-file", type=Path, help="default: <credential-file>.registration.json")
    return command_parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    arguments = parser().parse_args(argv)
    phase = PhaseLog(arguments.command) if arguments.command in ("enroll", "authenticate") else None
    final_status, failure = "aborted", None
    metadata = {}
    responses = []
    cluster = None
    try:
        if arguments.command == "create-random-credential":
            create_random_credential(arguments.output, arguments.question_bytes, arguments.answer_bytes)
            result: Dict[str, object] = {
                "action": "credential_created",
                "credential_file": str(arguments.output),
                "question_bytes": arguments.question_bytes,
                "answer_bytes": arguments.answer_bytes,
            }
        elif arguments.command == "show-network":
            cluster, source_path = load_network_config(arguments.config, arguments.client_config)
            result = network_summary(cluster, arguments.config, source_path)
        else:
            username = validate_username(arguments.username)
            cluster, source_path = load_network_config(arguments.config, arguments.client_config)
            emit("用户 IP:端口：{}:{}".format(cluster["client"]["host"], cluster["client"]["port"]))
            for endpoint in cluster["servers"]:
                emit("[{}] 服务器 IP:端口：{}:{}".format(
                    endpoint["server_id"], endpoint["host"], endpoint["port"]))
            credential = load_credential(arguments.credential_file)
            receipt_path = arguments.receipt_file or Path(str(arguments.credential_file) + ".registration.json")
            if arguments.command == "enroll":
                operation = "enroll"
                round_id = None
                enrollment_id = None
            else:
                operation = "authenticate"
                round_id = "round_" + secrets.token_urlsafe(18).replace("-", "_")
                try:
                    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    raise ProtocolError("missing registration receipt; enroll successfully first") from exc
                if (receipt.get("username") != username or receipt.get("credential_id") != arguments.credential_id
                        or receipt.get("participants") != public_topology(cluster)):
                    raise ProtocolError("registration receipt does not match user/credential/cluster")
                enrollment_id = receipt.get("enrollment_id")
            messages, metadata = prepare_messages(
                operation,
                username,
                arguments.credential_id,
                credential,
                cluster["server_count"],
                round_id,
                enrollment_id,
            )
            responses = distribute(cluster, arguments.ca_file, messages, arguments.timeout)
            if operation == "enroll":
                if any(r.get("status") not in ("enrolled", "replaced", "already_enrolled") for r in responses):
                    raise ProtocolError("registration was not acknowledged by every node")
                write_json_atomic(receipt_path, {"schema": "paper-auth-registration-receipt/v1",
                    "username": username, "credential_id": arguments.credential_id,
                    "enrollment_id": metadata["enrollment_id"], "participants": public_topology(cluster)})
            result = {
                "action": operation,
                "username": username,
                "credential_id": arguments.credential_id,
                "round_id": round_id,
                "enrollment_id": metadata["enrollment_id"],
                "server_count": metadata["server_count"],
                "client_endpoint": cluster["client"],
                "client_config": source_path,
                "responses": responses,
            }
            if operation == "authenticate":
                result["status"], result["accepted"] = summarize_authentication(responses)
                final_status = result["status"]
                failure = next((r.get("error") for r in responses if r.get("error")), None)
            else:
                final_status = "completed"
            phase.stop()
            for endpoint, message in zip(cluster["servers"], messages):
                print_shares(endpoint["server_id"], message, "注册" if operation == "enroll" else "认证候选")
        if arguments.command == "show-network":
            print(json.dumps(result, indent=2, sort_keys=True))
        if result.get("status") == "rejected":
            return 1
        if result.get("status") == "aborted":
            return 2
        return 0
    except (OSError, ProtocolError, UserProcessError, ssl.SSLError, socket.timeout) as exc:
        failure = str(exc)
        if phase is None:
            print("错误：{}".format(exc), file=sys.stderr)
        return 2
    finally:
        if phase is not None:
            phase.finish(final_status, failure)
            print_measurements(arguments.command, responses, cluster["server_count"] if cluster else 0,
                               final_status, metadata.get("registration_compute_ns"))


if __name__ == "__main__":
    raise SystemExit(main())
