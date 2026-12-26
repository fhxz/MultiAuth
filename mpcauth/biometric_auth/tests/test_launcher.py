import argparse
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
import unittest

from biometric_auth.demo import configuration, check_ports, PROJECT
from biometric_auth.protocol import DEFAULT_CONFIG, load_cluster, write_json, load_json
from biometric_auth.console import share_lines

SCRIPT = PROJECT / "scripts/local_biometric_auth_network_demo.sh"


class LauncherTests(unittest.TestCase):
    def prepare(self, root):
        cluster = load_cluster(DEFAULT_CONFIG)
        cluster["servers"] = cluster["servers"][:2]
        cluster["server_count"] = 2
        reservations = []
        try:
            ports = []
            for _ in range(3):
                listener = socket.socket()
                reservations.append(listener)
                listener.bind(("127.0.0.1", 0))
                ports.append(listener.getsockname()[1])
            for node, port in zip(cluster["servers"], ports):
                node["port"] = port
            write_json(root / "cluster.json", cluster)
            write_json(root / "client.json", dict(schema="bio-vector-client/v1", host="127.0.0.1", port=ports[-1]))
        finally:
            for listener in reservations:
                listener.close()
        command = ["bash", str(SCRIPT), "--config", str(root / "cluster.json"),
                   "--client-config", str(root / "client.json"), "--output-dir", str(root / "run")]
        return cluster, command

    def assert_nodes_stopped(self, cluster):
        for node in cluster["servers"]:
            with socket.socket() as probe:
                probe.settimeout(.5)
                self.assertNotEqual(probe.connect_ex((node["host"], node["port"])), 0)

    def test_one_click_retains_data_without_overwriting_existing_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cluster, command = self.prepare(root)
            # Run from outside the repository to exercise the shell's cwd handling.
            result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("尚无认证结果", result.stdout)
            self.assertEqual(result.stdout.count("用户生物特征向量（"), 2)
            self.assertEqual(result.stdout.count("向量分片（128 维"), 4)
            self.assertEqual(result.stdout.count("[125-128]"), 6)
            self.assertTrue((root / "run/receipt.json").is_file())
            for node in cluster["servers"]:
                self.assertTrue((root / "run" / node["server_id"] / "registrations/alice/bio_1.json").is_file())
                record = load_json(root / "run" / node["server_id"] / "registrations/alice/bio_1.json")
                printed = "\n".join(share_lines(node["server_id"], record["share_b64"], "enroll"))
                self.assertIn(printed, result.stdout)
                server_log = (root / "run" / (node["server_id"] + ".log")).read_text()
                self.assertIn(printed, server_log)
                self.assertNotIn("用户生物特征向量", server_log)
                candidates = list((root / "run" / node["server_id"] / "pending/alice/bio_1").glob("*.json"))
                self.assertEqual(len(candidates), 1)
                self.assertIsNone(load_json(candidates[0])["accepted"])
            self.assert_nodes_stopped(cluster)
            receipt = (root / "run/receipt.json").read_bytes()
            retry = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=10)
            self.assertEqual(retry.returncode, 2)
            self.assertEqual((root / "run/receipt.json").read_bytes(), receipt)
            self.assert_nodes_stopped(cluster)

    def test_keep_running_interrupt_stops_only_launched_nodes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cluster, command = self.prepare(root)
            with (root / "launcher.log").open("w") as log:
                process = subprocess.Popen(command + ["--keep-running", "--hide-sensitive"], cwd=root, stdout=log, stderr=subprocess.STDOUT)
                try:
                    deadline = time.monotonic() + 25
                    while "服务器持续运行" not in (root / "launcher.log").read_text():
                        self.assertIsNone(process.poll(), (root / "launcher.log").read_text())
                        if time.monotonic() > deadline:
                            self.fail("launcher did not reach serving state")
                        time.sleep(.05)
                    for node in cluster["servers"]:
                        with socket.socket() as probe:
                            probe.settimeout(.5)
                            self.assertEqual(probe.connect_ex((node["host"], node["port"])), 0)
                    process.send_signal(signal.SIGINT)
                    self.assertEqual(process.wait(timeout=20), 130)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=20)
            self.assert_nodes_stopped(cluster)
            self.assertTrue((root / "run/receipt.json").exists())
            self.assertNotIn("用户生物特征向量", (root / "launcher.log").read_text())
            self.assertNotIn("向量分片（", (root / "launcher.log").read_text())
            for node in cluster["servers"]:
                self.assertNotIn("向量分片（", (root / "run" / (node["server_id"] + ".log")).read_text())

    def test_conflicting_ports_are_rejected_without_killing_listener(self):
        args = argparse.Namespace(config=None, client_config=None, servers=2, base_port=28000, client_port=28000)
        cluster, source = configuration(args)
        with self.assertRaises(ValueError):
            check_ports(cluster, source)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            cluster["servers"][0]["port"] = listener.getsockname()[1]
            with self.assertRaises(ValueError):
                check_ports(cluster, dict(host="127.0.0.1", port=29000))
            self.assertGreaterEqual(listener.fileno(), 0)

    def test_remote_config_and_ambiguous_overrides_are_rejected(self):
        remote = DEFAULT_CONFIG.parent / "distributed.example.json"
        args = argparse.Namespace(config=remote, client_config=DEFAULT_CONFIG.parent / "client.json",
                                  servers=None, base_port=None, client_port=None)
        with self.assertRaisesRegex(ValueError, "loopback"):
            configuration(args)
        args.config = DEFAULT_CONFIG
        args.servers = 3
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            configuration(args)
