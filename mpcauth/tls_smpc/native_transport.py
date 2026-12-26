"""Explicit EMP multi-port adapter; does NOT reinterpret cluster.mpc_port."""

from dataclasses import dataclass
from typing import Tuple

from .config import ClusterConfig, fields, port
from .errors import ConfigurationError

TRANSPORT_SCHEMA = "tls-smpc-emp-port-map/v1"


@dataclass(frozen=True)
class EMPPortMap:
    cluster: ClusterConfig
    bases: Tuple[int, ...]

    def __post_init__(self):
        if not isinstance(self.cluster, ClusterConfig) or type(self.bases) is not tuple:
            raise ConfigurationError("EMP map requires a validated cluster and tuple of bases")
        if len(self.bases) != self.cluster.party_count:
            raise ConfigurationError("EMP bases must match the participant count")
        for base in self.bases:
            port(base, "EMP base_port")
        occupied = {(node.host, p) for node in self.cluster.participants
                    for p in (node.control_port, node.mpc_port)}
        for channel in self.channels():
            port(channel["port"], "derived EMP port")
            endpoint = channel["host"], channel["port"]
            if endpoint in occupied:
                raise ConfigurationError("EMP channel overlaps another channel or reserved public endpoint")
            occupied.add(endpoint)

    def channels(self):
        n = self.cluster.party_count
        return [dict(initiator=self.cluster.participants[i-1].id, listener=node.id,
                     group=g, channel=c, host=node.host,
                     port=self.bases[j-1] + 2*g*(n*n+1) + 2*(i*n+j) + c)
                for j, node in enumerate(self.cluster.participants, 1)
                for i in range(1, j) for g in range(2) for c in range(2)]

    def to_dict(self):
        return dict(schema=TRANSPORT_SCHEMA, cluster_digest=self.cluster.cluster_digest,
                    bases=[dict(participant_id=node.id, base_port=base)
                           for node, base in zip(self.cluster.participants, self.bases)])

    @classmethod
    def from_dict(cls, value, cluster):
        fields(value, ("schema", "cluster_digest", "bases"), "EMP transport map")
        if value["schema"] != TRANSPORT_SCHEMA or value["cluster_digest"] != cluster.cluster_digest:
            raise ConfigurationError("EMP transport schema/cluster mismatch")
        entries = value["bases"]
        if not isinstance(entries, list) or len(entries) != cluster.party_count:
            raise ConfigurationError("EMP bases must list all participants")
        bases = []
        for node, entry in zip(cluster.participants, entries):
            fields(entry, ("participant_id", "base_port"), "EMP base")
            if entry["participant_id"] != node.id:
                raise ConfigurationError("EMP base identities/order mismatch")
            bases.append(entry["base_port"])
        return cls(cluster, tuple(bases))


def make_port_map(cluster, base_port=35000):
    return EMPPortMap(cluster, (base_port,) * cluster.party_count)
