from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from tls_smpc import BackendUnavailableError, ConfigurationError, ContractError, open_session
from tls_smpc.config import load_json, load_node, local_cluster
from tls_smpc.contracts import SessionRequest, Target
from tls_smpc.errors import SessionAbortedError
from tls_smpc.native_backend import (NativeBackend, NATIVE_PROTOCOL, RESULT_PREFIX, default_binary,
                                     parse_result)
from tls_smpc.native_demo import prepare
from tls_smpc.native_transport import EMPPortMap, TRANSPORT_SCHEMA, make_port_map

PROJECT = Path(__file__).resolve().parents[2]
BINARIES_PRESENT = all(default_binary(n).is_file() for n in (2, 3, 4))


class NativeContractTests(unittest.TestCase):
    def test_explicit_port_map_for_multiple_counts(self):
        for count in (2, 3, 4, 5):
            cluster = local_cluster(count)
            before = cluster.to_dict()
            plan = make_port_map(cluster)
            self.assertEqual(EMPPortMap.from_dict(plan.to_dict(), cluster), plan)
            channels = plan.channels()
            self.assertEqual(len(channels), 2 * count * (count-1))
            self.assertEqual(len({(p["host"], p["port"]) for p in channels}), len(channels))
            self.assertEqual(cluster.to_dict(), before)
            self.assertTrue(all(p["port"] > 35000 for p in channels))

    def test_transport_rejects_collisions_overflow_and_wrong_cluster(self):
        cluster = local_cluster(3)
        for bases in ((35000,), (True, 35000, 35000), (35000, 30990, 35000), (65535,)*3):
            with self.subTest(bases=bases), self.assertRaises(ConfigurationError):
                EMPPortMap(cluster, bases)
        value = make_port_map(cluster).to_dict()
        value["bases"][0]["participant_id"] = "node-3"
        with self.assertRaises(ConfigurationError):
            EMPPortMap.from_dict(value, cluster)
        with self.assertRaises(ConfigurationError):
            EMPPortMap.from_dict(make_port_map(cluster).to_dict(), replace(cluster, relay_id="node-2"))

    def test_result_validation_requires_exit_and_all_bindings(self):
        cluster = local_cluster(2)
        request = SessionRequest(cluster, "native-smoke", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, "gateway.example.test", "direct_tls", "reserved-v1"))
        local = load_node(PROJECT / "tls_smpc/config/node-1.example.json", cluster)
        description = dict(protocol=NATIVE_PROTOCOL, party_count=2, input_bytes=16,
                           circuit_digest="c"*64, transport=TRANSPORT_SCHEMA, tls_session_available=False)
        value = dict(description, job_id="d"*64, session_id=request.session_id,
                     participant_id="node-1", status="completed", diagnostic_equal=False)
        encoded = RESULT_PREFIX + json.dumps(value)
        self.assertFalse(parse_result(encoded, 0, description, request, local, "d"*64)["diagnostic_equal"])
        for text, code in ((encoded, 2), (encoded, 124), (encoded + "\n" + encoded, 0), ("", 0)):
            with self.assertRaises(SessionAbortedError):
                parse_result(text, code, description, request, local, "d"*64)
        for field, wrong in (("job_id", "e"*64), ("participant_id", "node-2"), ("diagnostic_equal", 1),
                             ("tls_session_available", True), ("party_count", True)):
            with self.subTest(field=field), self.assertRaises(SessionAbortedError):
                parse_result(RESULT_PREFIX + json.dumps(dict(value, **{field: wrong})), 0,
                             description, request, local, "d"*64)

    @unittest.skipUnless(BINARIES_PRESENT, "build tls_smpc_native_2/3/4 first")
    def test_binaries_describe_and_never_claim_gateway_tls(self):
        for count in (2, 3, 4):
            backend = NativeBackend(default_binary(count))
            self.assertEqual(backend.describe()["party_count"], count)
            self.assertIs(backend.describe()["tls_session_available"], False)
            with self.assertRaises(BackendUnavailableError):
                backend.capabilities()
            with self.assertRaises(BackendUnavailableError):
                backend.open_session(None, None)

    @unittest.skipUnless(BINARIES_PRESENT, "build native binaries first")
    def test_native_rejects_invalid_stdin_before_network(self):
        for payload in ({}, dict(public_json="{}", job_id="a"*64, local={}, left_share="00"*16, right_share="00"*16)):
            result = subprocess.run([str(default_binary(2)), "--smoke"], input=json.dumps(payload)+"\n",
                                    capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(RESULT_PREFIX, result.stdout)


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1",
                     "set TLS_SMPC_NATIVE_INTEGRATION=1 for real N-party TCP/mTLS/EMP tests")
class NativeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(BINARIES_PRESENT, "build tls_smpc_native_2, _3 and _4 before integration tests")
        self.temporary = tempfile.TemporaryDirectory(prefix="tls-native-tests-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.counter = 0

    def fixture(self, count=3, case="equal", timeout=10):
        self.counter += 1
        root = self.root / ("run-" + str(self.counter))
        cluster = local_cluster(count)
        for _ in range(50):
            sockets = []
            plan = make_port_map(cluster, 36000 + secrets.randbelow(15000))
            try:
                for endpoint in plan.channels():
                    listener = socket.socket()
                    sockets.append(listener)
                    listener.bind((endpoint["host"], endpoint["port"]))
                break
            except OSError:
                continue
            finally:
                for listener in sockets:
                    listener.close()
        else:
            self.fail("cannot allocate a free EMP port map")
        request = prepare(root, cluster, plan, case, timeout)
        locals_ = [load_node(root / node.id / "node.json", cluster) for node in cluster.participants]
        inputs = [load_json(root / node.id / "input.json") for node in cluster.participants]
        return root, request, plan, locals_, inputs

    def run_nodes(self, request, plan, locals_, inputs, requests=None):
        backends = [NativeBackend(default_binary(request.cluster.party_count)) for _ in locals_]
        def run(index):
            try:
                value = inputs[index]
                return backends[index].run_smoke(requests[index] if requests else request, locals_[index], plan,
                    bytes.fromhex(value["left_share"]), bytes.fromhex(value["right_share"]))
            except (ValueError, SessionAbortedError) as exc:
                return exc
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            futures = [pool.submit(run, i) for i in range(len(locals_))]
            results = [f.result(timeout=request.timeout_seconds + 5) for f in futures]
        for backend in backends:
            self.assertIsNone(backend._process)
        return results

    def test_equal_and_different_for_two_three_four_parties(self):
        for count in (2, 3, 4):
            for case in ("equal", "different"):
                with self.subTest(count=count, case=case):
                    root, request, plan, locals_, inputs = self.fixture(count, case)
                    results = self.run_nodes(request, plan, locals_, inputs)
                    self.assertTrue(all(isinstance(r, dict) for r in results), results)
                    self.assertEqual(len({r["job_id"] for r in results}), 1)
                    for local, value, result in zip(locals_, inputs, results):
                        self.assertIs(result["diagnostic_equal"], case == "equal")
                        self.assertIs(result["tls_session_available"], False)
                        self.assertNotIn("accepted", result)
                        run_dir = local.state_dir / "native-smoke" / request.session_id
                        self.assertEqual(load_json(run_dir / "result.json")["status"], "completed")
                        state_text = "".join(p.read_text() for p in run_dir.iterdir())
                        self.assertNotIn(value["left_share"], state_text)
                        self.assertNotIn(value["right_share"], state_text)
                        with self.assertRaises(ContractError):
                            NativeBackend(default_binary(count)).run_smoke(request, local, plan,
                                bytes.fromhex(value["left_share"]), bytes.fromhex(value["right_share"]))

    def test_target_mismatch_aborts_all_nodes(self):
        _, request, plan, locals_, inputs = self.fixture(timeout=3)
        requests = [replace(request, target=replace(request.target, port=34444)), request, request]
        results = self.run_nodes(request, plan, locals_, inputs, requests)
        self.assertTrue(all(isinstance(r, SessionAbortedError) for r in results), results)
        for local, spec in zip(locals_, requests):
            self.assertEqual(load_json(local.state_dir / "native-smoke" / spec.session_id / "result.json")["status"], "aborted")

    def test_missing_node_timeout_then_fresh_session_recovers(self):
        _, request, plan, locals_, inputs = self.fixture(timeout=2)
        started = time.monotonic()
        results = self.run_nodes(request, plan, locals_[:2], inputs[:2])
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(all(isinstance(r, SessionAbortedError) for r in results), results)
        fresh = replace(request, nonce=secrets.token_hex(32), timeout_seconds=10)
        results = self.run_nodes(fresh, plan, locals_, inputs)
        self.assertTrue(all(isinstance(r, dict) and r["diagnostic_equal"] for r in results), results)

    def test_certificate_identity_and_untrusted_ca_rejected(self):
        for wrong_ca in (False, True):
            _, request, plan, locals_, inputs = self.fixture(count=2, timeout=2)
            if wrong_ca:
                other, _, _, _, _ = self.fixture(count=2)
                locals_[0] = replace(locals_[0], peer_ca_file=other / "issuer/ca.pem")
            else:
                locals_[0] = replace(locals_[0], cert_file=locals_[1].cert_file, key_file=locals_[1].key_file)
            results = self.run_nodes(request, plan, locals_, inputs)
            self.assertTrue(all(isinstance(r, SessionAbortedError) for r in results), results)

    def test_binary_mismatch_and_api_tls_unavailable(self):
        _, request, plan, locals_, inputs = self.fixture(count=3)
        backend = NativeBackend(default_binary(2))
        with self.assertRaises(ConfigurationError):
            backend.run_smoke(request, locals_[0], plan, bytes(16), bytes(16))
        self.assertFalse(locals_[0].state_dir.exists())
        with self.assertRaises(BackendUnavailableError):
            open_session(request, locals_[0], NativeBackend(default_binary(3)))

    def test_cancellation_cleans_child_and_busy_state(self):
        _, request, plan, locals_, inputs = self.fixture(count=2, timeout=20)
        backend = NativeBackend(default_binary(2))
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(backend.run_smoke, request, locals_[0], plan, bytes(16), bytes(16))
            deadline = time.monotonic()+5
            while backend._process is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertIsNotNone(backend._process)
            process = backend._process
            try:
                with self.assertRaises(ContractError):
                    NativeBackend(default_binary(2)).run_smoke(replace(request, nonce="c"*64),
                        locals_[0], plan, bytes(16), bytes(16))
            finally:
                backend.cancel()
            with self.assertRaises(SessionAbortedError):
                pending.result(timeout=5)
        self.assertIsNotNone(process.poll())
        result = load_json(locals_[0].state_dir / "native-smoke" / request.session_id / "result.json")
        self.assertEqual(result["status"], "aborted")
        self.assertIsNone(result["diagnostic_equal"])

    def test_manual_cli_launch_per_node(self):
        root, request, plan, locals_, inputs = self.fixture(count=2)
        processes = []
        try:
            for node in request.cluster.participants:
                processes.append(subprocess.Popen([sys.executable, "-m", "tls_smpc.native_backend", "smoke",
                    "--config", str(root / "cluster.json"), "--session-file", str(root / "session.json"),
                    "--transport-file", str(root / "emp-ports.json"),
                    "--node-config", str(root / node.id / "node.json"), "--input-file", str(root / node.id / "input.json")],
                    cwd=PROJECT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
            for process in processes:
                stdout, stderr = process.communicate(timeout=15)
                self.assertEqual(process.returncode, 0, stderr)
                self.assertTrue(json.loads(stdout)["diagnostic_equal"])
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                process.communicate()

    def test_one_command_demo(self):
        _, _, plan, _, _ = self.fixture(count=3)
        process = subprocess.run(["bash", str(PROJECT / "scripts/local_tls_smpc_native_demo.sh"),
            "--parties", "3", "--case", "different", "--timeout", "10", "--base-port", str(plan.bases[0])],
            cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads(process.stdout)
        self.assertEqual(result["party_count"], 3)
        self.assertIs(result["diagnostic_equal"], False)
        self.assertIs(result["tls_session_available"], False)
        self.assertEqual(len(result["results"]), 3)
