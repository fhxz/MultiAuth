from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

from tls_smpc.config import load_node, local_cluster
from tls_smpc.contracts import SessionRequest, Target
from tls_smpc.errors import BackendUnavailableError, ConfigurationError, ContractError, SessionAbortedError
from tls_smpc.key_exchange import (GENERATOR, P, GX, GY, KeyExchangeRequest, KeyExchangeResult, validate_point)
from tls_smpc.key_exchange_backend import (MASCOTKeyExchangeBackend, MASCOTTransport, load_operation,
                                          parse_result, public_inputs, sha256_file, compile_program)
from tls_smpc.key_exchange_demo import default_spdz_home, openssl, prepare, reference_secret


class KeyExchangeContractTests(unittest.TestCase):
    def setUp(self):
        self.session = SessionRequest(local_cluster(3), "sms", "a"*64, "b"*64,
            Target("127.0.0.1", 34443, "gateway.example.test", "direct_tls", "test-v1"))
        self.operation = KeyExchangeRequest(self.session.session_id, "node-1", 0, "c"*64, GENERATOR, "d"*64)

    def test_points_reject_invalid_noncanonical_and_infinity(self):
        self.assertEqual(validate_point(GENERATOR), (GX, GY))
        for point in (b"\0", b"\x02"+GENERATOR[1:33], b"\x04"+b"\0"*64,
                      b"\x04"+P.to_bytes(32, "big")+GENERATOR[33:], GENERATOR[:-1]+b"\0"):
            with self.subTest(point=point[:2]), self.assertRaises(ContractError):
                validate_point(point)

    def test_public_bindings_and_result_local_share(self):
        self.assertEqual(self.operation.operation_id, replace(self.operation, participant_id="node-2").operation_id)
        for changes in (dict(transcript_digest="f"*64), dict(context_id="e"*64), dict(sequence=1)):
            self.assertNotEqual(replace(self.operation, **changes).operation_id, self.operation.operation_id)
        with self.assertRaises(ContractError):
            replace(self.operation, group="x25519")
        with self.assertRaises(ContractError):
            self.operation.validate_for(self.session, "node-2")
        result = KeyExchangeResult(self.operation.operation_id, "node-1", GENERATOR, bytes(range(32)))
        self.assertIs(result.validate_for(self.operation), result)
        self.assertEqual(result.as_local_share().data, bytes(range(32)))
        self.assertNotIn(repr(bytes(range(32))), repr(result))

    def test_output_requires_exit_complete_point_binding_and_exact_counts(self):
        job = "12"*32
        lines = (["KEX_PUBLIC="+str(b) for b in GENERATOR[1:]] +
                 ["KEX_SHARE="+str(b) for b in range(32)] +
                 ["KEX_BIND="+str(b) for b in bytes.fromhex(job)] + ["KEX_DONE=1"])
        output = "\n".join(lines)
        self.assertEqual(parse_result(output, 0, self.operation, job).premaster_share, bytes(range(32)))
        for text, code, binding in ((output, 1, job), (output, 0, "00"*32),
                (output+"\nKEX_DONE=1", 0, job), (output+"\nKEX_SHARE=4", 0, job),
                (output.replace("KEX_SHARE=0", "KEX_SHARE=256"), 0, job),
                (output.replace("KEX_DONE=1", ""), 0, job)):
            with self.assertRaises(SessionAbortedError):
                parse_result(text, code, self.operation, binding)

    def test_transport_and_limb_roundtrip(self):
        transport = MASCOTTransport(self.session.cluster, ("a"*64, "b"*64, "c"*64))
        self.assertEqual(MASCOTTransport.from_dict(transport.to_dict(), self.session.cluster), transport)
        value = transport.to_dict()
        value["certificates"][0]["spdz_name"] = "P1"
        with self.assertRaises(ConfigurationError):
            MASCOTTransport.from_dict(value, self.session.cluster)
        with self.assertRaises(ConfigurationError):
            MASCOTTransport(self.session.cluster, ("a"*64,)*3)
        job = bytes(range(32))
        values = public_inputs(self.operation, job.hex())
        self.assertEqual(b"".join(x.to_bytes(8, "little") for x in values[:4]), job)
        self.assertEqual(sum(values[4+i] << (64*i) for i in range(4)), GX)
        self.assertEqual(sum(values[8+i] << (64*i) for i in range(4)), GY)


@unittest.skipUnless((default_spdz_home() / "compile.py").is_file(), "MP-SPDZ not installed")
class KeyExchangeBuildTests(unittest.TestCase):
    def test_reproducible_build_and_modified_cache_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first, plan = compile_program(default_spdz_home(), 2, root / "a")
            _, second = compile_program(default_spdz_home(), 2, root / "b")
            self.assertEqual(plan, second)
            self.assertNotIn("memory instructions not preserved", (first / "compile.log").read_text())
            schedule = first / "Programs/Schedules/p256-2.sch"
            self.assertNotIn(str(default_spdz_home().resolve()), schedule.read_text())
            schedule.write_text(schedule.read_text() + "modified\n")
            with self.assertRaises(ConfigurationError):
                compile_program(default_spdz_home(), 2, root / "a")


@unittest.skipUnless(os.environ.get("TLS_SMPC_NATIVE_INTEGRATION") == "1",
                     "set TLS_SMPC_NATIVE_INTEGRATION=1 for real MASCOT TCP/mTLS tests")
class KeyExchangeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="tls-kex-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.counter = 0
        self.home = default_spdz_home()

    def fixture(self, count=2, timeout=180):
        self.counter += 1
        for _ in range(100):
            cluster = local_cluster(count, 38000+secrets.randbelow(16000))
            sockets = []
            try:
                for node in cluster.participants:
                    sock = socket.socket()
                    sockets.append(sock)
                    sock.bind((node.host, node.mpc_port))
                break
            except OSError:
                continue
            finally:
                for sock in sockets:
                    sock.close()
        else:
            self.fail("no free test ports")
        root = self.root / str(self.counter)
        session, transport = prepare(root, cluster, timeout)
        locals_ = [load_node(root / p.id / "node.json", cluster) for p in cluster.participants]
        operations = [load_operation(root / "operation.json", session, p.id) for p in cluster.participants]
        backends = [MASCOTKeyExchangeBackend(self.home) for _ in locals_]
        backends[0].plan(count)
        return root, session, transport, locals_, operations, backends

    def run_nodes(self, fixture, operations=None):
        root, session, transport, locals_, original, backends = fixture
        operations = operations or original
        def run(i):
            try:
                return backends[i].exchange(session, locals_[i], transport,
                    root / locals_[i].participant_id / "mascot-credentials", operations[i])
            except (ValueError, SessionAbortedError) as exc:
                return exc
        with ThreadPoolExecutor(max_workers=len(locals_)) as pool:
            results = list(pool.map(run, range(len(locals_))))
        self.assertTrue(all(b._process is None for b in backends))
        return results

    def test_openssl_agreement_two_three_four_parties_and_no_secret_logs(self):
        for count in (2, 3, 4):
            with self.subTest(count=count):
                fixture = self.fixture(count)
                root, session, transport, locals_, operations, backends = fixture
                results = self.run_nodes(fixture)
                self.assertTrue(all(isinstance(r, KeyExchangeResult) for r in results), results)
                self.assertEqual(len({r.client_public_key for r in results}), 1)
                combined = bytearray(32)
                for result in results:
                    for i, value in enumerate(result.premaster_share):
                        combined[i] ^= value
                self.assertEqual(bytes(combined), reference_secret(root, results[0].client_public_key))
                for i, local in enumerate(locals_):
                    private = list((root / local.participant_id / "mascot-credentials").glob("*.key"))
                    self.assertEqual([p.name for p in private], ["P{}.key".format(i)])
                    self.assertFalse(list(local.state_dir.rglob("private-*")))
                    logs = "".join(p.read_text() for p in local.state_dir.rglob("*.json"))
                    self.assertNotIn(results[i].premaster_share.hex(), logs)
                    self.assertNotIn(bytes(combined).hex(), logs)
                    with self.assertRaises(ContractError):
                        backends[i].exchange(session, local, transport, private[0].parent, operations[i])
                    # Context reuse also fails with a NEW sequence number.
                    with self.assertRaises(ContractError):
                        backends[i].exchange(session, local, transport, private[0].parent,
                                             replace(operations[i], sequence=1))
                    with self.assertRaises(BackendUnavailableError):
                        backends[i].open_session(session, local)
                if count == 3:
                    self.check_prf_composition(root, session, results, bytes(combined))

    def check_prf_composition(self, root, session, results, expected_premaster):
        from tls_smpc.contracts import PublicBytes
        from tls_smpc.crypto import CryptoRequest, TLS12_PRF_SHA256
        from tls_smpc.crypto_backend import NativeCryptoBackend
        from tls_smpc.native_backend import default_binary
        from tls_smpc.native_demo import prepare as prepare_emp
        from tls_smpc.native_transport import make_port_map
        from tls_smpc.tests.crypto_vectors import reference_prf, xor_test_shares
        cluster = session.cluster
        transport = make_port_map(cluster, 55000)
        emp = root / "emp"
        prepare_emp(emp, cluster, transport, timeout=180)
        seed = bytes(range(64))
        def derive(i):
            node = cluster.participants[i]
            local = load_node(emp / node.id / "node.json", cluster)
            operation = CryptoRequest(session.session_id, node.id, 1, TLS12_PRF_SHA256,
                results[i].as_local_share(), PublicBytes(seed), b"master secret", 48)
            return NativeCryptoBackend(default_binary(cluster.party_count)).compute(session, local, transport, operation)
        with ThreadPoolExecutor(max_workers=cluster.party_count) as pool:
            derived = list(pool.map(derive, range(cluster.party_count)))
        self.assertEqual(xor_test_shares([r.share for r in derived]),
                         reference_prf(expected_premaster, b"master secret", seed, 48))

    def test_mismatched_transcript_and_server_point_abort(self):
        for change in (dict(transcript_digest="0"*64), dict(server_public_key=GENERATOR)):
            fixture = self.fixture(timeout=15)
            operations = list(fixture[4])
            operations[-1] = replace(operations[-1], **change)
            results = self.run_nodes(fixture, operations)
            self.assertTrue(all(isinstance(r, SessionAbortedError) for r in results), results)

    def test_timeout_consumes_context_and_cleans_process(self):
        root, session, transport, locals_, operations, backends = self.fixture(timeout=0.5)
        with self.assertRaises(SessionAbortedError):
            backends[0].exchange(session, locals_[0], transport,
                                 root / "node-1/mascot-credentials", operations[0])
        self.assertIsNone(backends[0]._process)
        self.assertFalse(list(locals_[0].state_dir.rglob("private-*")))
        with self.assertRaises(ContractError):
            backends[0].exchange(session, locals_[0], transport,
                                 root / "node-1/mascot-credentials", operations[0])

    def test_cancellation_terminates_waiting_process(self):
        root, session, transport, locals_, operations, backends = self.fixture(timeout=20)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(backends[0].exchange, session, locals_[0], transport,
                                 root / "node-1/mascot-credentials", operations[0])
            deadline = time.monotonic()+5
            while backends[0]._process is None and not future.done() and time.monotonic() < deadline:
                time.sleep(0.01)
            backends[0].cancel()
            with self.assertRaises(SessionAbortedError):
                future.result(timeout=5)
        self.assertIsNone(backends[0]._process)

    def test_wrong_certificate_pin_rejected_before_context_consumption(self):
        root, session, transport, locals_, operations, backends = self.fixture()
        cert = root / "node-1/mascot-credentials/P1.pem"
        cert.write_bytes((root / "node-1/mascot-credentials/P0.pem").read_bytes())
        with self.assertRaises(ConfigurationError):
            backends[0].exchange(session, locals_[0], transport,
                                 root / "node-1/mascot-credentials", operations[0])
        self.assertFalse((locals_[0].state_dir / "key-exchange").exists())

    def test_ca_and_multi_identity_certificates_rejected_even_with_matching_pins(self):
        root, session, transport, locals_, operations, backends = self.fixture()
        credentials = root / "node-1/mascot-credentials"
        cert, key = credentials / "P0.pem", credentials / "P0.key"
        for ca, names in (("TRUE", "DNS:P0"), ("FALSE", "DNS:P0,DNS:P1")):
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-sha256", "-days", "2",
                "-subj", "/CN=P0", "-addext", "subjectAltName="+names,
                "-addext", "basicConstraints=critical,CA:"+ca,
                "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                "-out", cert, "-keyout", key)
            changed = MASCOTTransport(session.cluster, (sha256_file(cert), transport.certificate_sha256[1]))
            with self.assertRaises(ConfigurationError):
                backends[0].exchange(session, locals_[0], changed, credentials, operations[0])
        self.assertFalse((locals_[0].state_dir / "key-exchange").exists())

    def test_requires_explicit_wildcard_bind(self):
        root, session, transport, locals_, operations, backends = self.fixture()
        with self.assertRaises(ConfigurationError):
            backends[0].exchange(session, replace(locals_[0], listen_host="127.0.0.1"), transport,
                                 root / "node-1/mascot-credentials", operations[0])

    def test_independent_cli_outputs_private_files_and_public_stdout(self):
        root, session, transport, locals_, operations, backends = self.fixture()
        def launch(i):
            local = root / locals_[i].participant_id
            return subprocess.run([sys.executable, "-m", "tls_smpc.key_exchange_backend",
                "--cluster", str(local / "cluster.json"), "--session", str(local / "session.json"),
                "--node", str(local / "node.json"), "--transport", str(local / "mascot-transport.json"),
                "--credentials", str(local / "mascot-credentials"),
                "--operation", str(local / "operation.json"), "--spdz-home", str(self.home),
                "--output", str(local / "result.json")], capture_output=True, text=True, timeout=200)
        with ThreadPoolExecutor(max_workers=2) as pool:
            processes = list(pool.map(launch, range(2)))
        combined = bytearray(32)
        points = set()
        for i, process in enumerate(processes):
            self.assertEqual(process.returncode, 0, process.stderr)
            path = root / locals_[i].participant_id / "result.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            result = json.loads(path.read_text())
            self.assertNotIn(result["premaster_share"], process.stdout + process.stderr)
            self.assertFalse(json.loads(process.stdout)["tls_session_available"])
            points.add(result["client_public_key"])
            for j, value in enumerate(bytes.fromhex(result["premaster_share"])):
                combined[j] ^= value
        self.assertEqual(len(points), 1)
        self.assertEqual(bytes(combined), reference_secret(root, bytes.fromhex(points.pop())))

    def test_mock_gateway_accepts_tls12_with_only_p256_offered(self):
        # Ordinary TLS capability probe only; does not claim a collective handshake.
        from test_services.certificates import generate, DEFAULT_SERVER_NAME
        from test_services.demo import wait_address, stop
        certs = self.root / "gateway-certs"
        generate(certs)
        log_path = self.root / "gateway.log"
        with log_path.open("w") as log:
            process = subprocess.Popen([sys.executable, "-m", "test_services.sms_gateway", "serve",
                "--port", "0", "--cert-file", str(certs / "server.pem"),
                "--key-file", str(certs / "server.key"), "--api-key-file", str(certs / "api-key.txt"),
                "--state-dir", str(self.root / "gateway-state")], stdout=log, stderr=subprocess.STDOUT)
            try:
                host, port = wait_address(process, log_path)
                context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
                context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
                context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
                context.set_ecdh_curve("prime256v1")
                with socket.create_connection((host, port), timeout=5) as raw:
                    with context.wrap_socket(raw, server_hostname=DEFAULT_SERVER_NAME) as channel:
                        self.assertEqual(channel.version(), "TLSv1.2")
                        self.assertEqual(channel.cipher()[0], "ECDHE-RSA-AES128-GCM-SHA256")
            finally:
                stop(process)


if __name__ == "__main__":
    unittest.main()
