from email.parser import BytesParser
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tls_smpc.config import local_cluster
from tls_smpc.contracts import LocalShare, PublicBytes, SessionRequest, Target
from tls_smpc.crypto import CryptoRequest, BYTES_EQUAL, SMS_HTTP_REQUEST
from tls_smpc.handshake.policy import RECORD_PROFILE
from tls_smpc.tests.crypto_vectors import split_test_value
from sms_auth.codec import format_request, receipt, receipt_check, request_template
from sms_auth.client import Client
from sms_auth.provision import prepare
from sms_auth.demo import PROJECT, wait_node
from test_services.demo import stop, wait_address
from test_services.sms_gateway import read_inbox

EVALUATOR = PROJECT/"build/bin/tls_smpc_crypto_circuit_test"


def session(count=2):
    return SessionRequest(local_cluster(count), "sms-codec-test", "a"*64, "b"*64,
        Target("127.0.0.1", 34443, "sms-gateway.example.test", "direct_tls", RECORD_PROFILE))


class CodecTests(unittest.TestCase):
    def evaluate(self, operation, key, count=2):
        # Public synthetic test vectors only; this evaluator is never used by nodes.
        keys = split_test_value(key, count)
        result = subprocess.run([str(EVALUATOR)], input=json.dumps(dict(operation=operation.public_descriptor(),
            parties=count, inputs_hex=b"".join(keys).hex())), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return bytes.fromhex(json.loads(result.stdout)["test_only_plaintext_hex"])

    def fields(self, phone, key, challenge):
        return bytes([len(phone)])+phone.encode()+bytes(16-len(phone)), bytes([len(key)])+key.encode()+bytes(128-len(key)), challenge

    def test_secret_lengths_padding_and_hex_encoding_two_three_four_parties(self):
        for n, phone, key in ((2, "+1202555", "A"*32), (3, "+12025550123", "a_Z-9"*8+"abc"),
                              (4, "+123456789012345", "b"*128)):
            parts = self.fields(phone, key, bytes(range(32)))
            operation = format_request(session(n), "node-1", *parts, "c"*64)
            wire = self.evaluate(operation, b"".join(parts), n)
            headers, body = wire.split(b"\r\n\r\n", 1)
            first, rest = headers.split(b"\r\n", 1)
            headers = BytesParser().parsebytes(rest+b"\r\n\r\n")
            self.assertEqual(first, b"POST /v1/sms/send HTTP/1.1")
            self.assertEqual(headers["Authorization"], "Bearer "+key)
            self.assertEqual(int(headers["Content-Length"]), len(body))
            self.assertEqual(json.loads(body), dict(request_id="c"*64, phone_number=phone, message=bytes(range(32)).hex()))
            self.assertEqual(len(wire), 510)

    def test_bad_secret_encoding_cannot_inject_http_or_return_a_valid_bearer(self):
        parts = self.fields("+12025550123", "A"*43, bytes(32))
        valid = b"".join(parts)
        for index, value in ((0, 255), (17, 0), (18, 13), (3, 34), (16, 1), (145, 1)):
            raw = bytearray(valid);raw[index] = value
            op = format_request(session(), "node-1", bytes(raw[:17]), bytes(raw[17:146]), bytes(raw[146:]), "c"*64)
            wire = self.evaluate(op, bytes(raw))
            self.assertEqual(wire.count(b"Authorization:"), 1)
            self.assertIn(b"Authorization: Bearer "+b"!"*137+b"\r\n", wire)

    def test_receipt_exact_match_rejects_wrong_id_status_and_trailing_data(self):
        good = receipt("c"*64)
        for value in (good, good.replace(b"201", b"200", 1), good.replace(b"c"*64, b"d"*64),
                      good.replace(b"stored", b"failed"), good[:-1]+b" "):
            op = receipt_check(session(), "node-1", value, "c"*64)
            self.assertEqual(self.evaluate(op, value), bytes(15)+bytes([value == good]))
        with self.assertRaises(ValueError): receipt_check(session(), "node-1", good+b"x", "c"*64)
        for length in (1, 256, 512, 1024):
            value = b"x"*length
            op = CryptoRequest(session().session_id, "node-1", 0, BYTES_EQUAL, LocalShare("value", value),
                PublicBytes(value), output_bytes=16)
            self.assertEqual(self.evaluate(op, value), bytes(15)+b"\x01")


@unittest.skipUnless(os.environ.get("SMS_AUTH_DELIVERY_TESTS") == "1", "enable full SMS/MPC/TLS integration")
class DeliveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sms-delivery-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def environment(self, count, wrong_receipt=False):
        root = self.root/str(count)
        deployment = prepare(root, "alice", "+12025550123", local_cluster(count, 42000), timeout=600)
        processes, logs = [], []
        def launch(args, path, code=None):
            log = path.open("w");logs.append(log)
            command = [sys.executable, "-m", *map(str, args)] if code is None else [sys.executable, "-c", code, *map(str, args[1:])]
            proc = subprocess.Popen(command, cwd=PROJECT, stdout=log, stderr=subprocess.STDOUT)
            processes.append(proc);return proc
        def cleanup():
            for process in reversed(processes): stop(process)
            for log in logs: log.close()
        self.addCleanup(cleanup)
        gateway = root/"gateway"
        bad_code = ("from test_services import sms_gateway as g\nfrom test_services.receipt import receipt\n"
            "g.receipt = lambda request_id: receipt('0'*64)\nraise SystemExit(g.main())\n") if wrong_receipt else None
        proc = launch(["test_services.sms_gateway", "serve", "--port", 34443, "--cert-file", gateway/"server.pem",
            "--key-file", gateway/"server.key", "--api-key-file", gateway/"api-key.txt", "--state-dir", root/"inbox",
            "--handshake-timeout", 600, "--request-timeout", 600], root/"gateway.log", bad_code)
        wait_address(proc, root/"gateway.log")
        for p in deployment.cluster.participants:
            log = root/(p.id+".log")
            proc = launch(["sms_auth.server", "--config", root/"nodes"/p.id/"sms-node.json"], log)
            wait_node(proc, log)
        return root, deployment, Client(root/"client/client.json"), cleanup

    def successful_round(self, count):
        root, deployment, client, cleanup = self.environment(count)
        try:
            delivery = client.send_challenge("alice")
            self.assertEqual(delivery["status"], "delivered")
            round_id = delivery["round_id"]
            request_id = delivery["nodes"][0]["details"]["delivery"]["request_id"]
            inbox = read_inbox(root/"inbox", request_id)
            self.assertEqual(len(inbox), 1)
            self.assertEqual(inbox[0]["phone_number"], "+12025550123")
            challenge = inbox[0]["message"]  # recipient role only; never passed to nodes
            self.assertEqual(len(challenge), 64)
            with self.assertRaises(ValueError): client.deliver_challenge("alice", round_id)
            result = client.respond("alice", round_id, challenge)
            self.assertEqual(result["status"], "authenticated")
            self.assertIs(result["authentication_complete"], True)
            with self.assertRaises(ValueError): client.respond("alice", round_id, challenge)
            self.assertEqual(len(read_inbox(root/"inbox", request_id)), 1)
            for participant in deployment.cluster.participants:
                node = root/"nodes"/participant.id
                self.assertFalse((node/"sms-state/rounds"/round_id/"challenge-private.json").exists())
                for path in node.rglob("*.json"):
                    self.assertNotIn(challenge, path.read_text())
                self.assertNotIn(challenge, (root/(participant.id+".log")).read_text())
        finally:
            cleanup()

    def test_real_two_party_authentication(self): self.successful_round(2)
    def test_real_three_party_authentication(self): self.successful_round(3)
    def test_real_four_party_authentication(self): self.successful_round(4)

    def test_one_wrong_node_response_rejects_all_and_consumes_round(self):
        root, deployment, client, cleanup = self.environment(2)
        prepared = client.begin_challenge("alice")
        round_id = prepared["round_id"]
        # Even the correct response is forbidden before receipt-confirmed delivery.
        with self.assertRaises(ValueError): client.respond("alice", round_id, "a"*64)
        delivery = client.deliver_challenge("alice", round_id)
        request_id = delivery["nodes"][0]["details"]["delivery"]["request_id"]
        challenge = read_inbox(root/"inbox", request_id)[0]["message"]
        original_call = client.call
        def wrong(participant, request):
            if participant.index == 2 and request["operation"] == "verify_response":
                raw = bytearray.fromhex(request["response_hex"]);raw[0] ^= 1
                request = dict(request, response_hex=raw.hex())
            return original_call(participant, request)
        with patch.object(client, "call", side_effect=wrong):
            result = client.respond("alice", round_id, challenge)
        self.assertEqual(result["status"], "rejected")
        self.assertTrue(all(n["status"] == "rejected" for n in result["nodes"]))
        self.assertIs(result["authentication_complete"], False)
        with self.assertRaises(ValueError): client.respond("alice", round_id, challenge)

    def test_valid_tls_with_wrong_receipt_never_permits_authentication(self):
        root, deployment, client, cleanup = self.environment(2, wrong_receipt=True)
        prepared = client.begin_challenge("alice")
        round_id = prepared["round_id"]
        with self.assertRaises(ValueError): client.deliver_challenge("alice", round_id)
        # Gateway stored the SMS, but acknowledgement of a different round is insufficient.
        request_id = prepared["nodes"][0]["details"]["challenge"]["session_id"]
        messages = read_inbox(root/"inbox", request_id)
        self.assertEqual(len(messages), 1)
        with self.assertRaises(ValueError): client.respond("alice", round_id, messages[0]["message"])
        with self.assertRaises(ValueError): client.deliver_challenge("alice", round_id)
        for p in deployment.cluster.participants:
            result = json.loads((root/"nodes"/p.id/"sms-state/rounds"/round_id/"delivery-result.json").read_text())
            self.assertEqual(result["status"], "error")
            self.assertIs(result["authentication_complete"], False)

    def test_full_authentication_demo_with_recipient_and_client_processes(self):
        output = self.root/"demo"
        result = subprocess.run([sys.executable, "-m", "sms_auth.demo", "--parties", "2", "--authenticate",
            "--output-dir", str(output)], cwd=PROJECT, capture_output=True, text=True, timeout=700)
        self.assertEqual(result.returncode, 0, result.stderr)
        value, _ = json.JSONDecoder().raw_decode(result.stdout)
        self.assertIs(value["authentication_complete"], True)
        challenge = (output/"recipient/challenge.txt").read_text().strip()
        self.assertNotIn(challenge, result.stdout)
        self.assertNotIn(challenge, result.stderr)
        self.assertEqual((output/"recipient/challenge.txt").stat().st_mode & 0o777, 0o600)
