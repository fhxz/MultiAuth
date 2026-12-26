"""Shared wire-format validation for the standalone MPCAuth reproduction."""

import base64
import json
import ipaddress
import os
from pathlib import Path
import re
import secrets
from typing import Dict, List, Mapping

from .user_process import HASH_SIZE_BYTES


PROTOCOL_VERSION = 2
CLUSTER_SCHEMA = "paper-auth-cluster/v3"
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_MESSAGE_BYTES = 16 * 1024
PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = PACKAGE_DIR / "config" / "local.json"
DEFAULT_CLIENT_CONFIG = PACKAGE_DIR / "config" / "client.json"
DEFAULT_RUNTIME = PACKAGE_DIR / "runtime"


class ProtocolError(ValueError):
    """Raised when a configuration or network message is invalid."""


def encode_share(value: bytes) -> str:
    if len(value) != HASH_SIZE_BYTES:
        raise ProtocolError("a hash share must be {} bytes".format(HASH_SIZE_BYTES))
    return base64.b64encode(value).decode("ascii")


def decode_share(value: object, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise ProtocolError("{} must be base64 text".format(field_name))
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ProtocolError("{} is not valid base64".format(field_name)) from exc
    if len(decoded) != HASH_SIZE_BYTES:
        raise ProtocolError("{} must decode to {} bytes".format(field_name, HASH_SIZE_BYTES))
    return decoded


def decode_json_line(raw: bytes) -> Dict[str, object]:
    if not raw or len(raw) > MAX_MESSAGE_BYTES:
        raise ProtocolError("message is empty or too large")
    try:
        message = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("message is not valid UTF-8 JSON") from exc
    if not isinstance(message, dict):
        raise ProtocolError("message must be a JSON object")
    return message


def encode_json_line(message: Mapping[str, object]) -> bytes:
    encoded = json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise ProtocolError("message is too large")
    return encoded + b"\n"


def validate_identifier(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_PATTERN.fullmatch(value):
        raise ProtocolError("{} has an invalid format".format(field_name))
    return value


def validate_username(value: object) -> str:
    if not isinstance(value, str) or not USERNAME_PATTERN.fullmatch(value):
        raise ProtocolError("username has an invalid format")
    return value


def write_json_atomic(path: Path, value: Mapping[str, object], mode: int = 0o600) -> None:
    """Write a JSON record atomically and restrict newly created file access."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + secrets.token_hex(8))
    try:
        with os.fdopen(os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(temporary), str(path))
        os.chmod(str(path), mode)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def load_cluster(path: Path) -> Dict[str, object]:
    try:
        cluster = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProtocolError("cannot read cluster configuration: {}".format(path)) from exc
    if not isinstance(cluster, dict) or cluster.get("schema") != CLUSTER_SCHEMA:
        raise ProtocolError("unsupported cluster configuration")
    servers = cluster.get("servers")
    if not isinstance(servers, list) or len(servers) < 2:
        raise ProtocolError("cluster requires at least two servers")
    if cluster.get("server_count") != len(servers):
        raise ProtocolError("server_count does not match the server list")

    client = cluster.get("client")
    if "client" in cluster:
        validate_client_endpoint(client)

    ids = set()
    endpoints = set()
    normalized: List[Dict[str, object]] = []
    for expected_index, server in enumerate(servers, start=1):
        if not isinstance(server, dict):
            raise ProtocolError("server entry must be an object")
        server_id = validate_identifier(server.get("server_id"), "server_id")
        if server_id in ids or server.get("server_index") != expected_index:
            raise ProtocolError("server ids and indexes must be unique and ordered")
        host = server.get("host")
        port = server.get("port")
        tls_server_name = server.get("tls_server_name")
        peer_port = server.get("peer_control_port")
        mpc_base = server.get("mpc_base_port")
        listen_host = server.get("listen_host", host)
        validate_ipv4(host, "server.host")
        validate_ipv4(listen_host, "server.listen_host")
        validate_port(port, "server.port")
        validate_port(peer_port, "server.peer_control_port")
        validate_port(mpc_base, "server.mpc_base_port")
        if host == "0.0.0.0":
            raise ProtocolError("server.host must be reachable; use listen_host for 0.0.0.0")
        if not isinstance(tls_server_name, str) or not tls_server_name:
            raise ProtocolError("tls_server_name is invalid")
        if (host, port) in endpoints:
            raise ProtocolError("server endpoints must be unique")
        ids.add(server_id)
        endpoints.add((host, port))
        normalized.append(
            {
                "server_id": server_id,
                "server_index": expected_index,
                "host": host,
                "listen_host": listen_host,
                "port": port,
                "peer_control_port": peer_port,
                "mpc_base_port": mpc_base,
                "tls_server_name": tls_server_name,
            }
        )
    result = {"schema": CLUSTER_SCHEMA, "server_count": len(normalized), "servers": normalized}
    if len({s["tls_server_name"] for s in normalized}) != len(normalized):
        raise ProtocolError("each server requires a distinct certificate DNS identity")
    listeners = set()
    for server in normalized:
        for port in [server["port"], server["peer_control_port"], *mpc_listen_ports(result, server)]:
            validate_port(port, "derived listener port")
            address = (server["host"], port)
            if address in listeners:
                raise ProtocolError("overlapping application/control/MPC listener endpoints")
            listeners.add(address)
    if client is not None:
        validate_source_conflicts(client, normalized)
        result["client"] = {"host": client["host"], "port": client["port"]}
    return result


def mpc_listen_ports(cluster, server):
    """Exactly mirrors the two NetIOMP groups and two channels per pair."""
    n, j = cluster["server_count"], server["server_index"]
    return [server["mpc_base_port"] + group * 2 * (n*n+1) + 2 * (i*n+j) + channel
            for group in range(2) for i in range(1, j) for channel in range(2)]


def public_topology(cluster):
    # Listen addresses may differ across hosts; routing and identities may not.
    return [{k: s[k] for k in ("server_id", "server_index", "host", "port",
                               "peer_control_port", "mpc_base_port", "tls_server_name")}
            for s in cluster["servers"]]


def validate_client_endpoint(client: object) -> None:
    if not isinstance(client, dict):
        raise ProtocolError("client endpoint must specify host and port")
    validate_ipv4(client.get("host"), "client.host")
    validate_port(client.get("port"), "client.port")
    if client["host"] == "0.0.0.0":
        raise ProtocolError("client.host must be a concrete local IPv4 address")


def validate_source_conflicts(client: Mapping[str, object], servers: List[Dict[str, object]]) -> None:
    for server in servers:
        # A wildcard listener on a *remote* machine is not a local conflict.
        if server["port"] == client["port"] and client["host"] in (server["host"], server["listen_host"]):
            raise ProtocolError("client source endpoint conflicts with a server listener")


def load_client_config(path: Path) -> Dict[str, object]:
    try:
        client = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProtocolError("cannot read client configuration: {}".format(path)) from exc
    if not isinstance(client, dict) or client.get("schema") != "paper-auth-client/v1":
        raise ProtocolError("unsupported client configuration")
    validate_client_endpoint(client)
    return {"host": client["host"], "port": client["port"]}


def validate_ipv4(value: object, field: str) -> None:
    try:
        if not isinstance(value, str):
            raise ValueError()
        ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise ProtocolError("{} must be an IPv4 address".format(field)) from exc


def validate_port(value: object, field: str) -> None:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ProtocolError("{} must be an integer between 1 and 65535".format(field))


def validate_request_common(message: Mapping[str, object]) -> None:
    if message.get("version") != PROTOCOL_VERSION:
        raise ProtocolError("unsupported protocol version")
    validate_username(message.get("username"))
    validate_identifier(message.get("credential_id"), "credential_id")
