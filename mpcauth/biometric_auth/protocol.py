"""Independent biometric transport, configuration and storage helpers."""

import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile

from .vectors import PROFILE, unpack_share

PACKAGE = Path(__file__).resolve().parent
RUNTIME = PACKAGE / "runtime"
DEFAULT_CONFIG = PACKAGE / "config/local.json"
DEFAULT_CLIENT = PACKAGE / "config/client.json"
PROTOCOL = "bio-vector-distribution/v1"
MAX_MESSAGE_BYTES = 16384


class ProtocolError(ValueError):
    pass


def identifier(value, name):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", value):
        raise ProtocolError("invalid " + name)
    return value


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ProtocolError("cannot read valid JSON: {}".format(path)) from exc


def write_json(path, value, *, overwrite=True):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=False, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            # Publish a complete file exclusively, even with concurrent clients.
            # The temporary file is on the same filesystem as its destination.
            os.link(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def address(host, port, allow_any=False, *, ephemeral=False):
    try:
        if not isinstance(host, str):
            raise ValueError()
        ipaddress.IPv4Address(host)
    except ValueError as exc:
        raise ProtocolError("host must be a valid IPv4 address") from exc
    if host == "0.0.0.0" and not allow_any:
        raise ProtocolError("connection/source host must not be 0.0.0.0")
    minimum = 0 if ephemeral else 1
    if type(port) is not int or not minimum <= port <= 65535:
        raise ProtocolError(f"port must be an integer in {minimum}..65535")


def validate_cluster(value):
    if not isinstance(value, dict) or value.get("schema") != "bio-vector-cluster/v1":
        raise ProtocolError("unsupported biometric cluster schema")
    servers = value.get("servers")
    if (not isinstance(servers, list) or len(servers) < 2
            or type(value.get("server_count")) is not int or value["server_count"] != len(servers)):
        raise ProtocolError("server_count must match a list of at least two servers")
    ids, endpoints, names, normalized = set(), set(), set(), []
    for index, server in enumerate(servers, 1):
        if not isinstance(server, dict):
            raise ProtocolError("server entry must be an object")
        node = identifier(server.get("server_id"), "server_id")
        if type(server.get("server_index")) is not int or server["server_index"] != index or node in ids:
            raise ProtocolError("server ids must be unique and indexes ordered from 1")
        host, port = server.get("host"), server.get("port")
        listen = server.get("listen_host", host)
        address(host, port)
        address(listen, port, allow_any=True)
        name = server.get("tls_server_name")
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name)
                or name in names or (host, port) in endpoints):
            raise ProtocolError("server endpoints and certificate DNS names must be valid and unique")
        ids.add(node)
        names.add(name)
        endpoints.add((host, port))
        normalized.append(dict(server_id=node, server_index=index, host=host, listen_host=listen,
                               port=port, tls_server_name=name))
    return dict(schema="bio-vector-cluster/v1", server_count=len(servers), servers=normalized)


def load_cluster(path):
    return validate_cluster(load_json(path))


def load_client(path, cluster):
    value = load_json(path)
    if not isinstance(value, dict) or value.get("schema") != "bio-vector-client/v1":
        raise ProtocolError("unsupported biometric client schema")
    address(value.get("host"), value.get("port"), ephemeral=True)
    if any(value["host"] in (s["host"], s["listen_host"]) and value["port"] == s["port"]
           for s in cluster["servers"]):
        raise ProtocolError("user source endpoint conflicts with a server listener")
    return {"host": value["host"], "port": value["port"]}


def cluster_id(cluster):
    topology = [{k: s[k] for k in ("server_id", "server_index", "host", "port", "tls_server_name")}
                for s in cluster["servers"]]
    return hashlib.sha256(json.dumps(topology, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def encode_message(message):
    raw = json.dumps(message, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(raw) > MAX_MESSAGE_BYTES:
        raise ProtocolError("message too large")
    return raw


def decode_message(raw):
    if not raw or len(raw) > MAX_MESSAGE_BYTES or not raw.endswith(b"\n"):
        raise ProtocolError("message must be a bounded newline-terminated JSON object")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise ProtocolError("invalid JSON message") from exc
    if not isinstance(value, dict):
        raise ProtocolError("message must be an object")
    return value


def validate_share(value):
    if not isinstance(value, str):
        raise ProtocolError("share_b64 must be Base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
        unpack_share(raw)
        if base64.b64encode(raw).decode() != value:
            raise ValueError("non-canonical Base64")
    except ValueError as exc:
        raise ProtocolError(str(exc)) from exc
    return value


def validate_request(message, cluster, endpoint):
    if message.get("protocol") != PROTOCOL or message.get("operation") not in ("enroll", "authenticate"):
        raise ProtocolError("unsupported biometric distribution operation")
    for field in ("username", "credential_id", "enrollment_id"):
        identifier(message.get(field), field)
    if (message.get("server_id") != endpoint["server_id"]
            or type(message.get("server_index")) is not int
            or message["server_index"] != endpoint["server_index"]
            or message.get("cluster_id") != cluster_id(cluster)):
        raise ProtocolError("request belongs to a different node or cluster")
    if message.get("encoding") != PROFILE:
        raise ProtocolError("encoding profile mismatch")
    validate_share(message.get("share_b64"))
    if message["operation"] == "authenticate":
        identifier(message.get("round_id"), "round_id")
