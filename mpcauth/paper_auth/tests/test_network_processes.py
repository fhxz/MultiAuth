"""Real TLS subprocess tests: fixed source binding and restart/re-enrollment."""

from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

from paper_auth.client import distribute, prepare_messages, load_network_config, request_server, summarize_authentication
from paper_auth.protocol import DEFAULT_CONFIG, PROTOCOL_VERSION, ProtocolError, load_cluster, write_json_atomic
from paper_auth.user_process import Credential
from paper_auth.worker import initialize


PROJECT = Path(__file__).resolve().parents[2]


def free_port(host):
    with socket.socket() as listener:
        listener.bind((host, 0))
        return listener.getsockname()[1]


class NetworkProcessesTest(unittest.TestCase):
    def test_fixed_source_and_overwrite_after_real_server_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config, _ = load_network_config(DEFAULT_CONFIG)
            config["servers"] = config["servers"][:2]
            config["server_count"] = 2
            # Distinct destination IPs, not merely different localhost ports.
            for index, endpoint in enumerate(config["servers"], 1):
                endpoint["host"] = endpoint["listen_host"] = "127.0.0.{}".format(index)
                endpoint["port"] = free_port(endpoint["host"])
                endpoint["peer_control_port"] = free_port(endpoint["host"])
            used_ports = {item["port"] for item in config["servers"]}
            source_port = free_port("127.0.0.1")
            while source_port in used_ports:
                source_port = free_port("127.0.0.1")
            config["client"]["port"] = source_port
            config_path = root / "cluster.json"
            server_config = dict(config)
            source = server_config.pop("client")
            write_json_atomic(config_path, server_config)
            client_path = root / "client.json"
            write_json_atomic(client_path, {"schema": "paper-auth-client/v1", **source})
            config, _ = load_network_config(config_path, client_path)
            subprocess.run(
                ["bash", "scripts/generate_paper_auth_test_certs.sh", str(root / "certs"), "2"],
                cwd=PROJECT, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            processes = []
            logs = []

            def stop_nodes():
                for process in processes:
                    if process.poll() is None:
                        process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                processes.clear()
                for log in logs:
                    log.close()
                logs.clear()

            def start_nodes():
                context = ssl.create_default_context(cafile=str(root / "certs" / "ca.pem"))
                for endpoint in config["servers"]:
                    node = endpoint["server_id"]
                    log = (root / (node + ".log")).open("ab")
                    logs.append(log)
                    process = subprocess.Popen([
                        sys.executable, "-m", "paper_auth.server", "--config", str(config_path),
                        "--server-id", node, "--state-dir", str(root / node),
                        "--cert-file", str(root / "certs" / (node + ".pem")),
                        "--key-file", str(root / "certs" / (node + ".key")),
                        "--ready-timeout", "2", "--mpc-timeout", "20",
                    ], cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
                    processes.append(process)
                    deadline = time.monotonic() + 5
                    while True:
                        self.assertIsNone(process.poll(), "server exited; check startup configuration")
                        try:
                            with socket.create_connection((endpoint["host"], endpoint["port"]), timeout=.5) as raw:
                                with context.wrap_socket(raw, server_hostname=endpoint["tls_server_name"]) as connection:
                                    connection.sendall(b'{}\n')
                                    connection.recv(4096)
                            break
                        except ConnectionRefusedError:
                            if time.monotonic() > deadline:
                                self.fail("server failed to start")
                            time.sleep(.03)

            enrollment_id = None
            def send(operation, credential, round_id=None):
                nonlocal enrollment_id
                messages, metadata = prepare_messages(operation, "alice", "cred_1", credential, 2, round_id,
                                                       enrollment_id if operation == "authenticate" else None)
                results = distribute(config, root / "certs" / "ca.pem", messages, 90)
                if operation == "enroll":
                    enrollment_id = metadata["enrollment_id"]
                for result in results:
                    self.assertEqual(result["client_endpoint"], config["client"])
                return messages, results

            def records():
                return [json.loads((root / item["server_id"] / "users" / "alice.json").read_text())
                        for item in config["servers"]]

            try:
                start_nodes()
                credential = Credential(b"question one", b"answer one")
                messages, results = send("enroll", credential)
                self.assertTrue(all(result["status"] == "enrolled" for result in results))
                old_records = records()
                send("authenticate", credential, "round_before_restart")
                self.assertEqual(records(), old_records)
                stop_nodes()
                start_nodes()
                self.assertEqual(records(), old_records)  # Startup itself does not erase shares.
                new_messages, results = send("enroll", Credential(b"question two", b"answer two"))
                self.assertTrue(all(result["status"] == "replaced" for result in results))
                new_records = records()
                for old, new, message in zip(old_records, new_records, new_messages):
                    self.assertNotEqual(old["registration_id"], new["registration_id"])
                    for field in ("question_hash_share_b64", "answer_hash_share_b64"):
                        self.assertEqual(new[field], message[field])
                        self.assertNotEqual(old[field], new[field])
                # Repeat registration with the same q,a also replaces the fresh shares.
                send("enroll", credential)
                current = records()
                _, results = send("authenticate", credential, "round_after_restart")
                self.assertTrue(all(result["status"] == "completed" and result["accepted"] is True for result in results), results)
                for wrong in (Credential(b"wrong question", credential.answer), Credential(credential.question, b"wrong answer")):
                    _, wrong_results = send("authenticate", wrong, "round_wrong_" + str(len(wrong.question)))
                    self.assertTrue(all(r["status"] == "completed" and r["accepted"] is False for r in wrong_results), wrong_results)
                self.assertEqual(records(), current)
                with self.assertRaisesRegex(ProtocolError, "older registration"):
                    send("authenticate", credential, "round_before_restart")
                replay, _ = prepare_messages("authenticate", "alice", "cred_1", credential, 2,
                                             "round_replay", enrollment_id)
                replay_results = distribute(config, root / "certs" / "ca.pem", replay, 30)
                self.assertEqual(summarize_authentication(replay_results), ("accepted", True))
                with self.assertRaisesRegex(ProtocolError, "already used"):
                    distribute(config, root / "certs" / "ca.pem", replay, 30)
                # A live node with no candidate must cause an abort, not acceptance.
                missing, _ = prepare_messages("authenticate", "alice", "cred_1", credential, 2,
                                              "round_missing_peer", enrollment_id)
                context = ssl.create_default_context(cafile=str(root / "certs" / "ca.pem"))
                aborted = request_server(config["servers"][0], context, missing[0], 10, config["client"])
                self.assertEqual(aborted["status"], "aborted")
                self.assertIsNone(aborted["accepted"])
                _, recovered = send("authenticate", credential, "round_after_abort")
                self.assertEqual(summarize_authentication(recovered), ("accepted", True))
                # A valid node certificate cannot impersonate a different sender id.
                peer_context = ssl.create_default_context(cafile=str(root / "certs" / "ca.pem"))
                peer_context.load_cert_chain(str(root / "certs/server-001.pem"), str(root / "certs/server-001.key"))
                peer = config["servers"][1]
                with socket.create_connection((peer["host"], peer["peer_control_port"]), timeout=2) as raw:
                    with peer_context.wrap_socket(raw, server_hostname=peer["tls_server_name"]) as connection:
                        connection.sendall((json.dumps({"version": PROTOCOL_VERSION, "operation": "status",
                            "sender": "server-002", "username": "alice", "round_id": "round_replay", "job_id": "fake"}) + "\n").encode())
                        with connection.makefile("rb") as stream:
                            response = json.loads(stream.readline())
                        self.assertFalse(response["ok"])
                mixed, _ = prepare_messages("authenticate", "alice", "cred_1", credential, 2,
                                            "round_mixed_batch", enrollment_id)
                mixed[1]["enrollment_id"] = "enroll_not_current"
                with self.assertRaises(ProtocolError):
                    distribute(config, root / "certs" / "ca.pem", mixed, 10)
                self.assertEqual(records(), current)
                # Invalid new shares must never destroy the valid stored registration.
                bad, _ = prepare_messages("enroll", "alice", "cred_1", credential, 2)
                for message in bad:
                    message["answer_hash_share_b64"] = "bad"
                with self.assertRaises(ProtocolError):
                    distribute(config, root / "certs" / "ca.pem", bad, 3)
                self.assertEqual(records(), current)
            finally:
                stop_nodes()


@unittest.skipUnless(os.environ.get("PAPER_AUTH_TEST_MATRIX") == "1",
                     "set PAPER_AUTH_TEST_MATRIX=1 after building the 2–5 party binaries")
class MultiPartyRegistrationTest(unittest.TestCase):
    def test_single_user_registration_and_authentication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            credential = root / "credential.json"
            subprocess.run([sys.executable, "-m", "paper_auth.client", "create-random-credential",
                            "--output", credential], cwd=PROJECT, check=True, stdout=subprocess.DEVNULL)
            for count in (2, 3, 4, 5):
                with self.subTest(count=count), ExitStack() as stack:
                    run = root / str(count)
                    run.mkdir()
                    cfg, certs, receipt = run / "cluster.json", run / "certs", run / "receipt.json"
                    initialize(cfg, count, "127.0.0.1", 31100, client_port=31700,
                               peer_base_port=31300, mpc_base_port=31500)
                    subprocess.run(["bash", "scripts/generate_paper_auth_test_certs.sh", certs, str(count)],
                                   cwd=PROJECT, check=True, capture_output=True)
                    cluster = load_cluster(cfg)
                    nodes = []

                    def client(operation, expected, credential_file=credential, receipt_file=receipt):
                        result = subprocess.run([sys.executable, "-m", "paper_auth.client", operation,
                            "--config", cfg, "--credential-file", credential_file, "--receipt-file", receipt_file,
                            "--ca-file", certs / "ca.pem", "--username", "alice", "--credential-id", "cred_1",
                            "--timeout", "15"], cwd=PROJECT, capture_output=True, text=True, timeout=20)
                        self.assertEqual(result.returncode, expected, result.stderr)
                        return result.stdout + result.stderr

                    for endpoint in cluster["servers"]:
                        node = endpoint["server_id"]
                        args = [sys.executable, "-m", "paper_auth.server", "--config", cfg, "--server-id", node,
                                "--state-dir", run / node, "--cert-file", certs / (node + ".pem"),
                                "--key-file", certs / (node + ".key"), "--ready-timeout", "3"]
                        if count == 5 and not nodes:
                            mismatch = subprocess.run(args + ["--mpc-binary", PROJECT / "build/bin/paper_auth_mpc_3"],
                                                      cwd=PROJECT, capture_output=True, text=True, timeout=5)
                            self.assertNotEqual(mismatch.returncode, 0)
                            self.assertIn("does not match configured participant count", mismatch.stderr)
                        proc = stack.enter_context(subprocess.Popen(args, cwd=PROJECT, stdout=subprocess.DEVNULL,
                                                                     stderr=subprocess.DEVNULL))
                        stack.callback(proc.terminate)
                        nodes.append(proc)
                        deadline = time.monotonic() + 8
                        while True:
                            self.assertIsNone(proc.poll(), f"{node} exited before becoming ready")
                            try:
                                with socket.create_connection((endpoint["host"], endpoint["port"]), timeout=1):
                                    break
                            except ConnectionRefusedError:
                                if time.monotonic() >= deadline:
                                    self.fail(f"{node} did not start")
                                time.sleep(.05)

                    registration_log = client("enroll", 0)
                    self.assertIn("注册离线计算时间：不适用", registration_log)
                    self.assertRegex(registration_log, r"注册在线计算时间：\d+\.\d{3} 毫秒")
                    registered = json.loads(receipt.read_text())
                    self.assertEqual(len(registered["participants"]), count)
                    for endpoint in cluster["servers"]:
                        node = endpoint["server_id"]
                        record = json.loads((run / node / "users/alice.json").read_text())
                        self.assertEqual(record["server_id"], node)
                        self.assertEqual(record["enrollment_id"], registered["enrollment_id"])
                    authentication_log = client("authenticate", 0)
                    self.assertIn("认证结果：通过", authentication_log)
                    self.assertIn(f"总门数 {1024*count+511}，其中 AND 门 511", authentication_log)
                    self.assertRegex(authentication_log, r"认证服务器间通信量：\d+\.\d{6} MB")
                    self.assertRegex(authentication_log, r"认证在线时间：\d+\.\d{3} 毫秒")
                    for field in ("question_b64", "answer_b64"):
                        wrong = json.loads(credential.read_text())
                        wrong[field] = "eA=="  # A one-byte value differs from the 32-byte original.
                        wrong_path = run / "wrong.json"
                        write_json_atomic(wrong_path, wrong)
                        self.assertIn("认证结果：不通过", client("authenticate", 1, wrong_path))
                    if count == 5:
                        output = client("authenticate", 2, receipt_file=root / "3/receipt.json")
                        self.assertIn("registration receipt does not match", output)

                    nodes[-1].terminate()
                    nodes[-1].wait(timeout=5)
                    self.assertIn("认证结果：中止", client("authenticate", 2))
                    partial = run / "partial-receipt.json"
                    client("enroll", 2, receipt_file=partial)
                    self.assertFalse(partial.exists())


class EndpointConfigTest(unittest.TestCase):
    def test_separate_client_file_and_remote_servers(self):
        config_dir = DEFAULT_CONFIG.parent
        cluster, source = load_network_config(
            config_dir / "distributed.example.json", config_dir / "client.distributed.example.json")
        self.assertEqual(cluster["client"], {"host": "192.168.1.50", "port": 26000})
        self.assertEqual(len({server["host"] for server in cluster["servers"]}), 3)
        self.assertTrue(source.endswith("client.distributed.example.json"))
        self.assertNotIn("client", load_cluster(DEFAULT_CONFIG))

    def test_explicit_client_file_overrides_legacy_endpoint(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cluster = load_cluster(DEFAULT_CONFIG)
            cluster["client"] = {"host": "127.0.0.1", "port": 26001}
            write_json_atomic(root / "cluster.json", cluster)
            write_json_atomic(root / "client.json", {"schema": "paper-auth-client/v1",
                                                     "host": "127.0.0.2", "port": 26002})
            legacy, _ = load_network_config(root / "cluster.json")
            self.assertEqual(legacy["client"]["port"], 26001)
            separate, _ = load_network_config(root / "cluster.json", root / "client.json")
            self.assertEqual(separate["client"], {"host": "127.0.0.2", "port": 26002})

    def test_invalid_source_endpoint_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cluster.json"
            for bad_client in (None, {"host": "invalid", "port": 26000},
                               {"host": "127.0.0.1", "port": 0},
                               {"host": "127.0.0.1", "port": 25000}):
                with self.subTest(client=bad_client):
                    config = load_cluster(DEFAULT_CONFIG)
                    config["client"] = bad_client
                    write_json_atomic(path, config)
                    with self.assertRaises(ProtocolError):
                        load_cluster(path)


if __name__ == "__main__":
    unittest.main()
