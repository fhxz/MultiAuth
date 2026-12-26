"""Public N-of-N topology and separate node-local settings (stdlib only)."""

from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
from pathlib import Path
import re
from typing import Tuple

from .errors import ConfigurationError

CLUSTER_SCHEMA = "tls-smpc-cluster/v1"
NODE_SCHEMA = "tls-smpc-node/v1"


def fields(value, required, name):
    if not isinstance(value, dict) or set(value) != set(required):
        raise ConfigurationError("{} must contain exactly: {}".format(name, ", ".join(sorted(required))))


def identifier(value, name):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", value):
        raise ConfigurationError("invalid " + name)
    return value


def dns_name(value, name):
    if not isinstance(value, str) or len(value) > 253:
        raise ConfigurationError("invalid " + name)
    labels = value.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ConfigurationError(name + " must be a lowercase ASCII DNS name")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ConfigurationError(name + " must be a DNS certificate identity, not an IP")


def ipv4(value, name, wildcard=False):
    try:
        if not isinstance(value, str):
            raise ValueError()
        address = ipaddress.IPv4Address(value)
        if address.is_multicast or value == "255.255.255.255" or (address.is_unspecified and not wildcard):
            raise ValueError()
    except ValueError as exc:
        raise ConfigurationError(name + " must be a unicast IPv4 address" + (" or 0.0.0.0" if wildcard else "")) from exc
    return value


def port(value, name):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ConfigurationError(name + " must be an integer in 1..65535")
    return value


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


def _unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ConfigurationError("duplicate JSON field: " + key)
        value[key] = item
    return value


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    except (OSError, ValueError) as exc:
        raise ConfigurationError("cannot load configuration {}: {}".format(path, exc)) from exc


@dataclass(frozen=True)
class Participant:
    id: str
    index: int
    host: str
    control_port: int
    mpc_port: int
    tls_server_name: str

    def __post_init__(self):
        identifier(self.id, "participant.id")
        if type(self.index) is not int or self.index < 1:
            raise ConfigurationError("participant.index must be a positive integer")
        ipv4(self.host, "participant.host")
        port(self.control_port, "control_port")
        port(self.mpc_port, "mpc_port")
        if self.control_port == self.mpc_port:
            raise ConfigurationError("control and MPC endpoints must differ")
        dns_name(self.tls_server_name, "tls_server_name")

    def to_dict(self):
        return {key: getattr(self, key) for key in self.__dataclass_fields__}

    @classmethod
    def from_dict(cls, value):
        fields(value, cls.__dataclass_fields__, "participant")
        return cls(**value)


@dataclass(frozen=True)
class ClusterConfig:
    cluster_id: str
    participants: Tuple[Participant, ...]
    relay_id: str

    def __post_init__(self):
        identifier(self.cluster_id, "cluster_id")
        identifier(self.relay_id, "relay_id")
        if type(self.participants) is not tuple or len(self.participants) < 2:
            raise ConfigurationError("participants must contain at least two nodes")
        ids, names, endpoints = set(), set(), set()
        for index, node in enumerate(self.participants, 1):
            if not isinstance(node, Participant) or node.index != index:
                raise ConfigurationError("participants must be ordered with consecutive indexes starting at 1")
            if node.id in ids or node.tls_server_name in names:
                raise ConfigurationError("participant IDs and certificate identities must be unique")
            ids.add(node.id)
            names.add(node.tls_server_name)
            for number in (node.control_port, node.mpc_port):
                if (node.host, number) in endpoints:
                    raise ConfigurationError("overlapping control/MPC endpoints")
                endpoints.add((node.host, number))
        if self.relay_id not in ids:
            raise ConfigurationError("relay_id must identify a participant")

    @property
    def party_count(self):
        return len(self.participants)

    @property
    def cluster_digest(self):
        return digest(self.to_dict())

    def participant(self, node_id):
        for node in self.participants:
            if node.id == node_id:
                return node
        raise ConfigurationError("node is not a member of this cluster")

    def to_dict(self):
        return dict(schema=CLUSTER_SCHEMA, cluster_id=self.cluster_id,
                    participation="all", relay_id=self.relay_id,
                    participants=[node.to_dict() for node in self.participants])

    @classmethod
    def from_dict(cls, value):
        fields(value, ("schema", "cluster_id", "participation", "relay_id", "participants"), "cluster")
        if value["schema"] != CLUSTER_SCHEMA or value["participation"] != "all":
            raise ConfigurationError("only tls-smpc-cluster/v1 with N-of-N participation is supported")
        if not isinstance(value["participants"], list):
            raise ConfigurationError("participants must be a JSON array")
        return cls(value["cluster_id"], tuple(Participant.from_dict(n) for n in value["participants"]), value["relay_id"])


def load_cluster(path):
    return ClusterConfig.from_dict(load_json(path))


@dataclass(frozen=True)
class NodeConfig:
    """Local paths are never included in the shared cluster/session digest."""

    participant_id: str
    listen_host: str
    peer_ca_file: Path
    cert_file: Path
    key_file: Path = field(repr=False)
    gateway_ca_file: Path
    state_dir: Path

    def __post_init__(self):
        identifier(self.participant_id, "participant_id")
        ipv4(self.listen_host, "listen_host", wildcard=True)
        for name in ("peer_ca_file", "cert_file", "key_file", "gateway_ca_file", "state_dir"):
            path = getattr(self, name)
            if not isinstance(path, Path) or not path.is_absolute():
                raise ConfigurationError(name + " must be an absolute resolved Path")

    def validate_for(self, cluster):
        cluster.participant(self.participant_id)
        return self


def load_node(path, cluster):
    path = Path(path).resolve()
    value = load_json(path)
    path_fields = ("peer_ca_file", "cert_file", "key_file", "gateway_ca_file", "state_dir")
    fields(value, ("schema", "participant_id", "listen_host", *path_fields), "node")
    if value["schema"] != NODE_SCHEMA:
        raise ConfigurationError("unsupported node schema")
    resolved = {}
    for name in path_fields:
        raw = value[name]
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ConfigurationError("invalid path: " + name)
        resolved[name] = (path.parent / raw).resolve()
    return NodeConfig(value["participant_id"], value["listen_host"], **resolved).validate_for(cluster)


def local_cluster(count, base_port=31000, cluster_id="local-tls-smpc"):
    """Generate public loopback topology; no files, sockets or keys are created."""
    port(base_port, "base_port")
    if type(count) is not int or count < 2 or base_port + 2 * count - 1 > 65535:
        raise ConfigurationError("count must be >= 2 and all generated ports must fit in 1..65535")
    nodes = tuple(Participant("node-{}".format(i), i, "127.0.0.1", base_port + 2*(i-1),
                              base_port + 2*(i-1) + 1, "node-{}.example.test".format(i))
                  for i in range(1, count+1))
    return ClusterConfig(cluster_id, nodes, nodes[0].id)
