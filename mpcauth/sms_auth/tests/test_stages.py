import json
import unittest
from unittest.mock import patch, Mock
from dataclasses import replace

from tls_smpc.key_exchange_demo import default_spdz_home
from sms_auth.provision import split
from sms_auth.server import Node
from sms_auth.client import Client
from sms_auth.storage import PHONE_BYTES
from sms_auth.tests.test_sms import Provisioned


class StageContractTests(Provisioned):
    def test_registration_is_exclusive_and_response_does_not_contain_share(self):
        node = Node(self.bundle(), default_spdz_home())
        request = dict(self.request("register", "c"*64), username="new_user",
            phone_share=split("+12025550123", PHONE_BYTES, 2)[0].hex())
        try:
            reply = node.dispatch(request)
            self.assertEqual(reply["status"], "registration_pending")
            self.assertEqual(reply["details"]["profile"]["profile_status"], "pending_registration")
            self.assertFalse(reply["authentication_complete"])
            self.assertEqual(node.store.load("new_user").enrollment_id, "c"*64)
            self.assertNotIn(request["phone_share"], json.dumps(reply))
            changed = dict(request, round_id="d"*64)
            self.assertEqual(node.dispatch(changed)["status"], "error")
            self.assertEqual(node.store.load("new_user").enrollment_id, "c"*64)
        finally:
            node.cancel(); node.store.close()

    def test_prepared_request_without_material_never_falls_back(self):
        node = Node(self.bundle(), default_spdz_home())
        try:
            with patch("sms_auth.server.ChallengeBackend") as backend:
                result = node.dispatch(self.request("begin_prepared_challenge", "e"*64))
                self.assertEqual(result["status"], "error")
                backend.assert_not_called()
        finally:
            node.cancel(); node.store.close()

    def test_client_rejects_registration_ack_from_wrong_enrollment(self):
        client = Client(self.root/"2/client/client.json")
        def call(participant, request):
            from sms_auth import protocol
            profile = replace(self.store(2, participant.index).load("alice"), profile_status="pending_registration").public_summary()
            return protocol.response(request, participant.id, "registration_pending", dict(profile=profile))
        with patch.object(client, "call", side_effect=call):
            with self.assertRaises(ValueError): client.stage_registration("alice", "+12025550123")

    def test_pending_user_requires_offline_tls(self):
        node = Node(self.bundle(), default_spdz_home())
        try:
            node.store.register("needs_tls", "1"*64, "00"*PHONE_BYTES)
            with patch("sms_auth.server.ChallengeBackend") as backend:
                result = node.dispatch(dict(self.request("begin_challenge", "2"*64), username="needs_tls"))
                self.assertEqual(result["status"], "error")
                backend.assert_not_called()
            self.assertEqual(node.store.load("needs_tls").profile_status, "pending_registration")
        finally:
            node.cancel(); node.store.close()

    def test_registration_commits_only_after_collective_positive_verification(self):
        from sms_auth.challenge import ChallengeRound, LocalChallenge
        from sms_auth.delivery import delivery_summary, verification_summary
        for accepted in (False, True):
            node = Node(self.bundle(), default_spdz_home())
            username, round_id = ("confirmed", "3"*64) if accepted else ("unconfirmed", "4"*64)
            try:
                profile = node.store.register(username, round_id, "00"*PHONE_BYTES)
                round_ = ChallengeRound.for_profile(node.bundle.deployment, profile, round_id)
                def request(op): return dict(self.request(op, round_id), username=username)
                def create(profile, nonce, persist):
                    persist(LocalChallenge(round_, "node-1", bytes(32), bytes(32)))
                    return round_.public_summary(node.bundle.deployment)
                node.prepared_tls = Mock()
                with patch("sms_auth.server.ChallengeBackend") as cb:
                    cb.return_value.prepare.side_effect = create
                    self.assertEqual(node.dispatch(request("begin_challenge"))["status"], "awaiting_response")
                with patch("sms_auth.server.DeliveryBackend") as db:
                    db.return_value.deliver.return_value = delivery_summary(node.bundle.deployment, round_)
                    self.assertEqual(node.dispatch(request("deliver_challenge"))["status"], "delivered")
                self.assertEqual(node.store.load(username).profile_status, "pending_registration")
                with patch("sms_auth.server.VerificationBackend") as vb:
                    vb.return_value.verify.return_value = verification_summary(node.bundle.deployment, round_, accepted)
                    reply = node.dispatch(dict(request("verify_response"), response_hex="00"*32))
                self.assertEqual(reply["status"], "registered" if accepted else "rejected")
                self.assertFalse(reply["authentication_complete"])
                self.assertEqual(node.store.load(username).profile_status, "registered" if accepted else "pending_registration")
                self.assertEqual(node.dispatch(dict(request("verify_response"), response_hex="00"*32))["status"], "error")
            finally:
                node.cancel(); node.store.close()
