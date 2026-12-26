import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_services.demo import stop
from test_services.sms_gateway import load_api_key
from tls_smpc.config import local_cluster
from tls_smpc.key_exchange_demo import default_spdz_home
from sms_auth.client import Client
from sms_auth.config import NodeBundle
from sms_auth.demo import PROJECT, wait_node
from sms_auth.gateway import session_request
from sms_auth import protocol
from sms_auth.provision import prepare
from sms_auth.server import Node
from sms_auth.storage import API_KEY_BYTES, PHONE_BYTES, Store


class Provisioned(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sms-tests-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.deployments = {}
        for count in (2, 3, 4):
            cls.deployments[count] = prepare(cls.root/str(count), "alice", "+12025550123",
                local_cluster(count, 51000+count*20), service_base_port=52000+count*20,
                emp_base_port=53000+count*100)

    def bundle(self, count=2, index=1):
        return NodeBundle(self.root/str(count)/"nodes"/f"node-{index}"/"sms-node.json")

    def store(self, count=2, index=1):
        b = self.bundle(count, index)
        return Store(b.store_dir, b.deployment, b.local.participant_id)

    def request(self, operation="inspect", round_id="a"*64):
        return dict(protocol=protocol.PROTOCOL, deployment_digest=self.deployments[2].binding,
            username="alice", operation=operation, round_id=round_id)


class OfflineTests(Provisioned):
    def test_two_three_four_party_shares_reconstruct_only_synthetic_test_inputs(self):
        for count in (2, 3, 4):
            with self.subTest(parties=count):
                profiles = [self.store(count, i).load("alice") for i in range(1, count+1)]
                for attr, size, expected in (("phone", PHONE_BYTES, "+12025550123"),
                        ("api_key", API_KEY_BYTES, load_api_key(self.root/str(count)/"gateway/api-key.txt"))):
                    decoded = bytearray(size)
                    for p in profiles:
                        part = getattr(p, attr).data
                        self.assertEqual(len(part), size)
                        for i, byte in enumerate(part): decoded[i] ^= byte
                    self.assertEqual(decoded[1:1+decoded[0]].decode(), expected)
                    self.assertEqual(decoded[1+decoded[0]:], bytes(size-1-decoded[0]))
                for i, p in enumerate(profiles, 1):
                    node = self.root/str(count)/"nodes"/f"node-{i}"
                    self.assertEqual(list(node.glob("**/P*.key")), [node/"mascot-credentials"/f"P{i-1}.key"])
                    self.assertFalse(list(node.glob("**/api-key.txt")))
                    self.assertFalse(list(node.glob("**/ca.key")))
                    public = json.dumps(p.public_summary())
                    self.assertNotIn(p.phone.data.hex(), public)
                    self.assertNotIn(p.api_key.data.hex(), public)
                    self.assertNotIn("+12025550123", public)
                    self.assertNotIn(p.phone.data.hex(), repr(p))

    def test_moved_node_and_client_bundles_are_self_contained(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            shutil.copytree(self.root/"2/nodes/node-1", target/"node")
            shutil.copytree(self.root/"2/client", target/"client")
            moved = NodeBundle(target/"node/sms-node.json")
            self.assertEqual(Store(moved.store_dir, moved.deployment, "node-1").load("alice"), self.store().load("alice"))
            self.assertEqual(Client(target/"client/client.json").deployment, moved.deployment)
            self.assertTrue(moved.local.state_dir.is_relative_to(target))

    def test_foreign_node_share_and_world_readable_share_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)/"store"
            shutil.copytree(self.bundle().store_dir, target)
            path = target/"profiles/alice.json"
            shutil.copyfile(self.bundle(2, 2).store_dir/"profiles/alice.json", path)
            with self.assertRaises(ValueError): Store(target, self.deployments[2], "node-1").load("alice")
            shutil.copyfile(self.bundle().store_dir/"profiles/alice.json", path)
            path.chmod(0o644)
            with self.assertRaises(ValueError): Store(target, self.deployments[2], "node-1").load("alice")

    def test_mixed_deployment_and_path_traversal_rejected(self):
        with self.assertRaises(ValueError): Store(self.bundle().store_dir, self.deployments[3], "node-1").load("alice")
        for username in ("../alice", "/alice", "alice/../alice"):
            with self.assertRaises(ValueError): self.store().load(username)

    def test_port_collisions_and_wrong_tls_profile_rejected(self):
        from dataclasses import replace
        from tls_smpc.handshake.policy import PROFILE
        deployment = self.deployments[2]
        with self.assertRaises(ValueError):
            replace(deployment, service_ports=(deployment.cluster.participants[0].control_port, 54001))
        with self.assertRaises(ValueError):
            replace(deployment, target=replace(deployment.target, port=deployment.cluster.participants[0].mpc_port))
        with self.assertRaises(ValueError):
            replace(deployment, target=replace(deployment.target, tls_profile=PROFILE))
        channel = self.bundle().emp.channels()[0]
        ports = list(deployment.service_ports)
        ports[deployment.cluster.participant(channel["listener"]).index-1] = channel["port"]
        with self.assertRaises(ValueError):
            replace(deployment, service_ports=tuple(ports)).validate_transport(self.bundle().emp)

    def test_service_lease_excludes_second_owner(self):
        first, second = self.store(), self.store()
        first.acquire()
        try:
            with self.assertRaises(OSError): second.acquire()
        finally:
            first.close()
        second.acquire(); second.close()

    def test_failed_backend_consumes_round_without_reporting_authentication(self):
        node = Node(self.bundle(), default_spdz_home())
        try:
            request = self.request("probe_tls", "e"*64)
            with patch("sms_auth.server.backend_for", side_effect=RuntimeError("private backend detail")) as factory:
                first = node.dispatch(request)
                second = node.dispatch(request)
                self.assertEqual(factory.call_count, 1)
            self.assertEqual(first["status"], "error")
            self.assertEqual(second["status"], "error")
            self.assertIs(first["authentication_complete"], False)
            self.assertNotIn("private backend detail", json.dumps(first))
            node.lock.acquire()
            try: self.assertEqual(node.dispatch(self.request("probe_tls", "f"*64))["status"], "busy")
            finally: node.lock.release()
            self.assertEqual(node.dispatch(self.request())["status"], "provisioned")
        finally:
            node.cancel(); node.store.close()

    def test_client_rejects_mixed_enrollment_and_missing_node(self):
        client = Client(self.root/"2/client/client.json")
        def call(participant, request):
            profile = self.store(2, participant.index).load("alice").public_summary()
            if participant.index == 2: profile["enrollment_id"] = "b"*64
            return protocol.response(request, participant.id, "provisioned", profile)
        with patch.object(client, "call", side_effect=call):
            with self.assertRaisesRegex(ValueError, "different enrollment"): client.inspect("alice")
        with patch.object(client, "call", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError): client.inspect("alice")

    def test_probe_session_binds_enrollment_and_fresh_round(self):
        from dataclasses import replace
        p = self.store().load("alice")
        d = self.deployments[2]
        first = session_request(d, p, "a"*64)
        self.assertNotEqual(first.session_id, session_request(d, p, "b"*64).session_id)
        self.assertNotEqual(first.session_id, session_request(d, replace(p, enrollment_id="c"*64), "a"*64).session_id)

    def test_malformed_frames_and_unsupported_auth_operation_rejected(self):
        class Stream:
            def __init__(self, raw): self.stream = io.BytesIO(raw)
            def recv(self, n): return self.stream.read(n)
        for raw in (b"\0\0\0\0", (protocol.MAX_FRAME+1).to_bytes(4, "big"),
                    b"\0\0\0\x02{", b'\0\0\0\x0d{"x":1,"x":2}'):
            with self.assertRaises(ValueError): protocol.receive(Stream(raw))
        with self.assertRaises(ValueError): protocol.validate_request(self.request("authenticate"), self.deployments[2])
        result = protocol.response(self.request(), "node-1", "provisioned", {})
        result["authentication_complete"] = True
        with self.assertRaises(ValueError): protocol.validate_response(result, self.request(), "node-1")


@unittest.skipUnless(os.environ.get("SMS_AUTH_NETWORK_TESTS") == "1", "enable independent node network tests")
class NetworkTests(Provisioned):
    def test_two_three_four_party_services_and_cli(self):
        for count in (2, 3, 4):
            with self.subTest(parties=count):
                processes, logs = [], []
                try:
                    for p in self.deployments[count].cluster.participants:
                        path = self.root/str(count)/(p.id+".log")
                        log = path.open("w"); logs.append(log)
                        proc = subprocess.Popen([sys.executable, "-m", "sms_auth.server", "--config",
                            str(self.root/str(count)/"nodes"/p.id/"sms-node.json")], cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
                        processes.append(proc); wait_node(proc, path)
                    client = Client(self.root/str(count)/"client/client.json")
                    result = client.inspect("alice")
                    self.assertEqual(result["party_count"], count)
                    self.assertIs(result["authentication_complete"], False)
                    self.assertIs(result["phone_ownership_verified"], False)
                    with self.assertRaises(ValueError): client.inspect("unknown-user")
                    completed = subprocess.run([sys.executable, "-m", "sms_auth.client", "inspect", "--config",
                        str(self.root/str(count)/"client/client.json"), "--username", "alice"], cwd=PROJECT,
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    self.assertEqual(json.loads(completed.stdout)["party_count"], count)
                    # Control-plane node credentials must not grant operator RPC access.
                    b = self.bundle(count)
                    context = ssl.create_default_context(cafile=b.local.peer_ca_file)
                    context.load_cert_chain(b.local.cert_file, b.local.key_file)
                    with self.assertRaises((ssl.SSLError, OSError, ValueError)):
                        with socket.create_connection(("127.0.0.1", self.deployments[count].service_ports[0]), timeout=5) as raw:
                            with context.wrap_socket(raw, server_hostname="node-1.example.test") as conn:
                                protocol.send(conn, dict(self.request(), deployment_digest=b.deployment.binding))
                                protocol.receive(conn)
                    stop(processes[-1])
                    with self.assertRaises(OSError): client.inspect("alice")
                finally:
                    for process in reversed(processes): stop(process)
                    for log in logs: log.close()


if __name__ == "__main__":
    unittest.main()
