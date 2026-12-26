import base64
from contextlib import redirect_stdout
import io
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest

from biometric_auth.certificates import generate
from biometric_auth.client import main as client_main, prepare_messages, distribute
from biometric_auth.demo import wait_ready, stop, PROJECT
from biometric_auth.protocol import DEFAULT_CONFIG, load_cluster, load_json, write_json, ProtocolError
from biometric_auth.vectors import encode_vector, unpack_share, MODULUS


def free_port(host):
    with socket.socket() as listener:
        listener.bind((host, 0))
        return listener.getsockname()[1]


class NetworkTest(unittest.TestCase):
    def test_three_ip_processes_registration_submission_and_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, processes, logs = Path(temporary), [], []
            cluster = load_cluster(DEFAULT_CONFIG)
            for index, server in enumerate(cluster["servers"], 1):
                server["host"] = server["listen_host"] = "127.0.0.{}".format(index)
                server["port"] = free_port(server["host"])
            source = {"host": "127.0.0.1", "port": free_port("127.0.0.1")}
            while source["port"] == cluster["servers"][0]["port"]:
                source["port"] = free_port("127.0.0.1")
            write_json(root / "cluster.json", cluster)
            write_json(root / "client.json", {"schema": "bio-vector-client/v1", **source})
            write_json(root / "registered.json", [0.125]*128)
            write_json(root / "candidate.json", [-0.5]*128)
            generate(cluster, root / "certs")

            def start_nodes():
                for node in cluster["servers"]:
                    name = node["server_id"]
                    log = (root / (name + ".log")).open("ab")
                    logs.append(log)
                    process = subprocess.Popen([sys.executable, "-m", "biometric_auth.server", "--config", str(root / "cluster.json"),
                        "--server-id", name, "--state-dir", str(root / name), "--cert-file", str(root / "certs" / (name + ".pem")),
                        "--key-file", str(root / "certs" / (name + ".key"))], cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
                    processes.append(process)
                    wait_ready(node, root / "certs/ca.pem", process)

            def cli(operation, filename):
                submissions_before = set(root.glob('receipt.json.*.submission.json'))
                output = io.StringIO()
                with redirect_stdout(output):
                    code = client_main([operation, "--config", str(root / "cluster.json"), "--client-config", str(root / "client.json"),
                        "--ca-file", str(root / "certs/ca.pem"), "--vector-file", str(root / filename),
                        "--receipt-file", str(root / "receipt.json"), "--username", "alice", "--credential-id", "bio_1"])
                self.assertEqual(code, 0, output.getvalue())
                self.assertIn("毫秒", output.getvalue())
                self.assertEqual(output.getvalue().count("用户生物特征向量（"), 1)
                self.assertEqual(output.getvalue().count("向量分片（128 维"), 3)
                self.assertEqual(output.getvalue().count("[125-128]"), 4)
                self.assertNotIn("秘密共享（Base64）", output.getvalue())
                if operation == "authenticate":
                    self.assertIn("尚无认证结果", output.getvalue())
                    self.assertNotIn("认证结果：通过", output.getvalue())
                    submissions = set(root.glob('receipt.json.*.submission.json')) - submissions_before
                    self.assertEqual(len(submissions), 1)
                    metadata = load_json(submissions.pop())
                    self.assertEqual(metadata['schema'], 'bio-vector-submission/v1')
                    self.assertEqual(metadata['enrollment_id'], load_json(root/'receipt.json')['enrollment_id'])
                    self.assertEqual(metadata['acknowledged_servers'], [s['server_id'] for s in cluster['servers']])
                    self.assertNotIn('share_b64', metadata)
                    self.assertNotIn('vector', metadata)
                    for node in cluster['servers']:
                        candidate = load_json(root/node['server_id']/'pending/alice/bio_1'/
                                              (metadata['round_id']+'.json'))
                        self.assertEqual(candidate['enrollment_id'], metadata['enrollment_id'])

            def registration_paths():
                return [root / s["server_id"] / "registrations/alice/bio_1.json" for s in cluster["servers"]]

            try:
                start_nodes()
                cli("enroll", "registered.json")
                registered = [p.read_bytes() for p in registration_paths()]
                cli("authenticate", "candidate.json")
                self.assertEqual(registered, [p.read_bytes() for p in registration_paths()])
                candidates = [load_json(next((root / s["server_id"] / "pending/alice/bio_1").glob("*.json")))
                              for s in cluster["servers"]]
                shares = [unpack_share(base64.b64decode(c["share_b64"])) for c in candidates]
                self.assertEqual([sum(s[j] for s in shares) % MODULUS for j in range(128)], encode_vector([-0.5]*128))
                self.assertTrue(all(c["accepted"] is None and c["status"] == "pending_comparison" for c in candidates))
                batch = load_json(root / "receipt.json")["enrollment_id"]
                messages = prepare_messages("authenticate", cluster, "alice", "bio_1", [0.125]*128, batch)
                results = distribute(cluster, source, root / "certs/ca.pem", messages)
                self.assertTrue(all(r["client_endpoint"] == source for r in results))
                stop(processes)
                processes.clear()
                start_nodes()
                self.assertEqual(registered, [p.read_bytes() for p in registration_paths()])
                cli("authenticate", "candidate.json")
                cli("enroll", "candidate.json")
                self.assertNotEqual(registered, [p.read_bytes() for p in registration_paths()])
                with self.assertRaises(ProtocolError):
                    distribute(cluster, source, root / "certs/ca.pem", messages)
                # Partial registration never writes a success receipt.
                processes[-1].terminate()
                processes[-1].wait(timeout=12)
                # Partial candidate delivery must not produce an all-node receipt.
                failed_submission = root/'failed-submission.json'
                output = io.StringIO()
                with redirect_stdout(output):
                    code = client_main(['authenticate', '--config', str(root/'cluster.json'),
                        '--client-config', str(root/'client.json'), '--ca-file', str(root/'certs/ca.pem'),
                        '--vector-file', str(root/'candidate.json'), '--receipt-file', str(root/'receipt.json'),
                        '--submission-file', str(failed_submission), '--username', 'alice',
                        '--credential-id', 'bio_1', '--timeout', '1', '--hide-sensitive'])
                self.assertEqual(code, 2)
                self.assertFalse(failed_submission.exists())
                before = (root / "receipt.json").read_bytes()
                output = io.StringIO()
                with redirect_stdout(output):
                    code = client_main(["enroll", "--config", str(root / "cluster.json"), "--client-config", str(root / "client.json"),
                        "--ca-file", str(root / "certs/ca.pem"), "--vector-file", str(root / "registered.json"),
                        "--receipt-file", str(root / "receipt.json"), "--username", "alice", "--credential-id", "bio_1", "--timeout", "1"])
                self.assertEqual(code, 2)
                self.assertEqual((root / "receipt.json").read_bytes(), before)
            finally:
                stop(processes)
                for log in logs:
                    log.close()
