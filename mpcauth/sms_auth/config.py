"""Public deployment configuration, independent of secret profile files."""

from dataclasses import dataclass
from pathlib import Path

from tls_smpc.config import ClusterConfig, digest, fields, identifier, load_json, load_node, port
from tls_smpc.contracts import SessionRequest, Target, hex_digest
from tls_smpc.handshake.policy import RECORD_PROFILE
from tls_smpc.key_exchange_backend import MASCOTTransport
from tls_smpc.native_transport import EMPPortMap

SCHEMA = "sms-auth-deployment/v1"
CLIENT_NAME = "sms-experiment-client.example.test"


@dataclass(frozen=True)
class Deployment:
    deployment_id: str
    cluster: ClusterConfig
    service_ports: tuple
    target: Target
    credential_id: str
    timeout_seconds: float = 600

    def __post_init__(self):
        hex_digest(self.deployment_id, "deployment_id")
        identifier(self.credential_id, "credential_id")
        if not isinstance(self.cluster, ClusterConfig) or type(self.service_ports) is not tuple or len(self.service_ports) != self.cluster.party_count:
            raise ValueError("service ports must match cluster participants")
        if not isinstance(self.target, Target) or self.target.tls_profile != RECORD_PROFILE or self.target.connection_mode != "direct_tls":
            raise ValueError("SMS experiment requires the MFL512 direct TLS profile")
        occupied = {(p.host, number) for p in self.cluster.participants for number in (p.control_port, p.mpc_port)}
        if (self.target.host, self.target.port) in occupied:
            raise ValueError("gateway overlaps a participant endpoint")
        occupied.add((self.target.host, self.target.port))
        for participant, number in zip(self.cluster.participants, self.service_ports):
            port(number, "service_port")
            endpoint = participant.host, number
            if endpoint in occupied:
                raise ValueError("SMS service port overlaps another endpoint")
            occupied.add(endpoint)
        # Reuse the shared finite timeout contract and canonical float encoding.
        session = SessionRequest(self.cluster, "sms-config", "a"*64, "b"*64, self.target, self.timeout_seconds)
        object.__setattr__(self, "timeout_seconds", session.timeout_seconds)

    def to_dict(self):
        return dict(schema=SCHEMA, deployment_id=self.deployment_id, cluster=self.cluster.to_dict(),
            service_ports=list(self.service_ports), target=self.target.to_dict(), credential_id=self.credential_id,
            timeout_seconds=self.timeout_seconds)

    @property
    def binding(self):
        return digest(self.to_dict())

    def service_port(self, participant_id):
        return self.service_ports[self.cluster.participant(participant_id).index-1]

    def validate_transport(self, emp):
        if emp.cluster != self.cluster:
            raise ValueError("EMP transport differs from SMS deployment")
        endpoints = {(p.host, number) for p, number in zip(self.cluster.participants, self.service_ports)}
        endpoints.add((self.target.host, self.target.port))
        if any((c["host"], c["port"]) in endpoints for c in emp.channels()):
            raise ValueError("EMP channel overlaps SMS service or gateway")

    @classmethod
    def load(cls, path):
        value = load_json(path)
        fields(value, ("schema", "deployment_id", "cluster", "service_ports", "target", "credential_id", "timeout_seconds"), "SMS deployment")
        if value["schema"] != SCHEMA or not isinstance(value["service_ports"], list):
            raise ValueError("unsupported SMS deployment schema")
        return cls(value["deployment_id"], ClusterConfig.from_dict(value["cluster"]), tuple(value["service_ports"]),
                   Target.from_dict(value["target"]), value["credential_id"], value["timeout_seconds"])


class NodeBundle:
    """All paths are relative to this node's configuration, never the working directory."""
    def __init__(self, path):
        path = Path(path).resolve()
        value = load_json(path)
        path_fields = ("deployment_file", "tls_node_file", "emp_transport_file", "mascot_transport_file",
                       "mascot_credentials_dir", "store_dir", "client_ca_file")
        fields(value, ("schema", *path_fields), "SMS node bundle")
        if value["schema"] != "sms-auth-node/v1":
            raise ValueError("unsupported SMS node schema")
        for name in path_fields:
            if not isinstance(value[name], str) or not value[name] or "\0" in value[name]:
                raise ValueError("invalid SMS configuration path")
            setattr(self, name, (path.parent / value[name]).resolve())
        self.deployment = Deployment.load(self.deployment_file)
        self.local = load_node(self.tls_node_file, self.deployment.cluster)
        self.emp = EMPPortMap.from_dict(load_json(self.emp_transport_file), self.deployment.cluster)
        self.mascot = MASCOTTransport.from_dict(load_json(self.mascot_transport_file), self.deployment.cluster)
        self.deployment.validate_transport(self.emp)
        self.mascot.credentials(self.mascot_credentials_dir,
            self.deployment.cluster.participant(self.local.participant_id).index-1)
        for file in (self.local.cert_file, self.local.key_file, self.local.peer_ca_file,
                     self.local.gateway_ca_file, self.client_ca_file):
            if not file.is_file():
                raise ValueError("missing SMS node TLS credential")
