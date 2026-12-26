from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import reduce
import hmac
import json
import os
import secrets
import subprocess
import sys
import unittest
from unittest.mock import patch

from tls_smpc.config import local_cluster
from tls_smpc.key_exchange_demo import default_spdz_home
from sms_auth.challenge import ChallengeRound, LocalChallenge, response_message
from sms_auth.config import NodeBundle
from sms_auth.client import Client
from sms_auth.server import Node
from sms_auth.provision import prepare
from sms_auth.storage import Store
from sms_auth import protocol
from sms_auth.demo import PROJECT
from sms_auth.tests.test_sms import Provisioned


class ChallengeContractTests(Provisioned):
    def test_binding_and_domain_separation(self):
        deployment = self.deployments[2]
        profile = self.store().load("alice")
        round_ = ChallengeRound.for_profile(deployment, profile, "c"*64)
        self.assertEqual(ChallengeRound.from_dict(round_.to_dict()), round_)
        session = round_.session(deployment)
        messages = [response_message(session, i) for i in (1, 2)]
        self.assertNotEqual(*messages)
        for changes in (dict(username="bob"), dict(enrollment_id="d"*64), dict(round_id="e"*64)):
            other = replace(round_, **changes).session(deployment)
            self.assertNotEqual(messages[0], response_message(other, 1))
        with self.assertRaises(ValueError): round_.session(self.deployments[3])
        with self.assertRaises(ValueError): response_message(session, 0)

    def test_failure_after_persistence_never_exposes_usable_pending_state(self):
        node = Node(self.bundle(), default_spdz_home())
        request = self.request("begin_challenge", "d"*64)
        profile = node.store.load("alice")
        private = LocalChallenge(ChallengeRound.for_profile(self.deployments[2], profile, request["round_id"]),
            "node-1", b"s"*32, b"r"*32)
        def fail(profile, round_id, persist):
            persist(private)
            raise RuntimeError("failed final all-N barrier")
        try:
            with patch("sms_auth.server.ChallengeBackend") as factory:
                factory.return_value.prepare.side_effect = fail
                result = node.dispatch(request)
                second = node.dispatch(request)
                self.assertEqual(factory.call_count, 1)
            self.assertEqual(result["status"], "error")
            self.assertEqual(second["status"], "error")
            self.assertIs(result["authentication_complete"], False)
            with self.assertRaises(ValueError): node.store.load_challenge(request["round_id"])
            self.assertNotIn(private.challenge_share.hex(), json.dumps(result))
            self.assertNotIn(private.expected_response.hex(), repr(private))
        finally:
            node.cancel(); node.store.close()

    def test_client_rejects_injected_secret_or_different_round(self):
        client = Client(self.root/"2/client/client.json")
        def call(p, request):
            profile = self.store(2, p.index).load("alice")
            round_ = ChallengeRound.for_profile(self.deployments[2], profile, request["round_id"])
            summary = round_.public_summary(self.deployments[2])
            if p.index == 2: summary["expected_response"] = "ab"*32
            return protocol.response(request, p.id, "awaiting_response", dict(profile=profile.public_summary(), challenge=summary))
        with patch.object(client, "call", side_effect=call):
            with self.assertRaises(ValueError): client.collective("begin_challenge", "alice")


@unittest.skipUnless(os.environ.get("SMS_AUTH_NATIVE_TESTS") == "1", "enable real SMS challenge MPC tests")
class ChallengeIntegrationTests(Provisioned):
    def test_real_two_three_four_party_rounds_with_synthetic_contributions(self):
        for count in (2, 3, 4):
            nodes = [Node(self.bundle(count, i), default_spdz_home()) for i in range(1, count+1)]
            deployment = self.deployments[count]
            request = dict(protocol=protocol.PROTOCOL, deployment_digest=deployment.binding,
                operation="begin_challenge", username="alice", round_id=secrets.token_hex(32))
            # Deterministic synthetic contributions exist ONLY in this test process.
            contributions = [bytes([i])*32 for i in range(1, count+1)]
            challenge = bytes([reduce(int.__xor__, range(1, count+1))])*32
            try:
                with patch("sms_auth.challenge.secrets.token_bytes", side_effect=contributions):
                    with ThreadPoolExecutor(max_workers=count) as pool:
                        results = list(pool.map(lambda node: node.dispatch(request), nodes))
                for node, result in zip(nodes, results):
                    self.assertEqual(result["status"], "awaiting_response")
                    self.assertIs(result["authentication_complete"], False)
                    private = node.store.load_challenge(request["round_id"])
                    index = deployment.cluster.participant(node.bundle.local.participant_id).index
                    expected = hmac.digest(challenge, response_message(private.round.session(deployment), index), "sha256")
                    self.assertEqual(private.expected_response, expected)
                    self.assertNotIn(private.expected_response.hex(), json.dumps(result))
                    self.assertNotIn(private.challenge_share.hex(), json.dumps(result))
                    path = node.store.root/"rounds"/request["round_id"]/"challenge-private.json"
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(node.dispatch(request)["status"], "error")
                    self.assertEqual(node.store.load_challenge(request["round_id"]), private)
            finally:
                for node in nodes: node.cancel(); node.store.close()

    def test_missing_participant_aborts_and_consumes_round(self):
        root = self.root/"missing"
        deployment = prepare(root, "alice", "+12025550123", local_cluster(2, 57000),
            service_base_port=58000, emp_base_port=59000, timeout=3)
        bundle = NodeBundle(root/"nodes/node-1/sms-node.json")
        node = Node(bundle, default_spdz_home())
        request = dict(protocol=protocol.PROTOCOL, deployment_digest=deployment.binding,
            operation="begin_challenge", username="alice", round_id=secrets.token_hex(32))
        try:
            self.assertEqual(node.dispatch(request)["status"], "error")
            with self.assertRaises(ValueError): node.store.load_challenge(request["round_id"])
            self.assertEqual(node.dispatch(request)["status"], "error")
        finally:
            node.cancel(); node.store.close()

    def test_independent_process_cli_demo(self):
        output = self.root/"cli"
        process = subprocess.run([sys.executable, "-m", "sms_auth.demo", "--parties", "2", "--begin-challenge",
            "--output-dir", str(output), "--base-port", "55000", "--service-base-port", "55100",
            "--emp-base-port", "55200"], cwd=PROJECT, capture_output=True, text=True, timeout=180)
        self.assertEqual(process.returncode, 0, process.stderr)
        result, _ = json.JSONDecoder().raw_decode(process.stdout)
        self.assertEqual(result["status"], "awaiting_response")
        self.assertEqual(result["party_count"], 2)
        self.assertIs(result["authentication_complete"], False)
        for item in result["nodes"]:
            self.assertIs(item["details"]["challenge"]["sms_sent"], False)
            node = NodeBundle(output/"nodes"/item["participant_id"]/"sms-node.json")
            private = Store(node.store_dir, node.deployment, node.local.participant_id).load_challenge(item["round_id"])
            self.assertNotIn(private.challenge_share.hex(), process.stdout)
            self.assertNotIn(private.expected_response.hex(), process.stdout)
        self.assertFalse((output/"gateway.log").exists())
