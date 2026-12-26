import copy
from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path
import tempfile
import unittest

from tls_smpc import ConfigurationError, ClusterConfig, load_cluster, load_node, local_cluster

PACKAGE = Path(__file__).resolve().parents[1]


class ConfigurationTests(unittest.TestCase):
    def test_n_party_generation_roundtrip(self):
        for count in (2, 3, 4, 5, 12):
            with self.subTest(count=count):
                cluster = local_cluster(count)
                restored = ClusterConfig.from_dict(json.loads(json.dumps(cluster.to_dict())))
                self.assertEqual(restored, cluster)
                self.assertEqual(restored.party_count, count)
                self.assertEqual(restored.cluster_digest, cluster.cluster_digest)
                endpoints = [(n.host, p) for n in cluster.participants for p in (n.control_port, n.mpc_port)]
                self.assertEqual(len(set(endpoints)), count * 2)

    def test_invalid_counts_and_port_overflow(self):
        for count in (True, 0, 1, -1, 3.0, "3", 10**30):
            with self.subTest(count=count), self.assertRaises(ConfigurationError):
                local_cluster(count)
        for base in (True, 0, 65533, 65536):
            with self.subTest(base=base), self.assertRaises(ConfigurationError):
                local_cluster(3, base)
        self.assertEqual(local_cluster(2, 65532).participants[-1].mpc_port, 65535)

    def test_unknown_fields_and_non_all_participation_rejected(self):
        for key, value in (("schema", "old"), ("participation", "threshold"),
                           ("party_count", 3), ("api_key", "not-allowed"),
                           ("relay_id", "absent"), ("relay_id", {}), ("participants", {})):
            raw = local_cluster(3).to_dict()
            raw[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ConfigurationError):
                ClusterConfig.from_dict(raw)

    def test_identity_order_and_cross_channel_endpoint_conflicts(self):
        base = local_cluster(3).to_dict()
        changes = [
            ("id", "node-1"), ("index", 1), ("index", True), ("index", 3),
            ("host", "0.0.0.0"), ("host", "224.0.0.1"), ("host", "::1"),
            ("control_port", 31001), ("mpc_port", 31000), ("mpc_port", True),
            ("tls_server_name", "node-1.example.test"), ("tls_server_name", "*.test"),
            ("tls_server_name", "Node-2.example.test"), ("tls_server_name", "127.0.0.1"),
        ]
        for key, value in changes:
            raw = copy.deepcopy(base)
            raw["participants"][1][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ConfigurationError):
                ClusterConfig.from_dict(raw)
        base["participants"].reverse()
        with self.assertRaises(ConfigurationError):
            ClusterConfig.from_dict(base)

    def test_examples_and_same_ports_on_different_hosts(self):
        local = load_cluster(PACKAGE / "config/local.json")
        remote = load_cluster(PACKAGE / "config/distributed.example.json")
        self.assertEqual(local, local_cluster(3))
        self.assertEqual(remote.party_count, 3)
        self.assertEqual(len({n.mpc_port for n in remote.participants}), 1)
        self.assertNotEqual(local.cluster_digest, remote.cluster_digest)

    def test_binding_and_immutability(self):
        cluster = local_cluster(3)
        self.assertNotEqual(cluster.cluster_digest, replace(cluster, relay_id="node-2").cluster_digest)
        nodes = list(cluster.participants)
        nodes[0] = replace(nodes[0], mpc_port=33000)
        self.assertNotEqual(cluster.cluster_digest, replace(cluster, participants=tuple(nodes)).cluster_digest)
        with self.assertRaises(FrozenInstanceError):
            cluster.relay_id = "node-2"
        raw = cluster.to_dict()
        raw["participants"][0]["host"] = "192.0.2.1"
        self.assertEqual(cluster.participants[0].host, "127.0.0.1")

    def test_node_paths_relative_to_config_and_not_required_to_exist(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "node.json"
            raw = json.loads((PACKAGE / "config/node-1.example.json").read_text())
            raw.update(key_file="private/node.key", state_dir="state")
            config.write_text(json.dumps(raw))
            cluster = local_cluster(3)
            node = load_node(config, cluster)
            self.assertEqual(node.key_file, root / "private/node.key")
            self.assertEqual(node.state_dir, root / "state")
            self.assertFalse(node.state_dir.exists())
            self.assertFalse(node.key_file.exists())
            self.assertNotIn(str(node.key_file), repr(node))
            raw["participant_id"] = "foreign-node"
            config.write_text(json.dumps(raw))
            with self.assertRaises(ConfigurationError):
                load_node(config, cluster)

    def test_duplicate_json_fields_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cluster.json"
            path.write_text('{"schema":"one","schema":"two"}')
            with self.assertRaises(ConfigurationError):
                load_cluster(path)
