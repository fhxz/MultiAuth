import copy
from dataclasses import replace
import io
import json
from pathlib import Path
import secrets
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from email_auth import (ClientResponse, Deployment, EmailRound, InitializationRequest, LocalProfile,
                        MailProfile, NodeBundle, UnavailableEmailBackend, capabilities, local_deployment)
from email_auth.__main__ import main
from email_auth.config import BODY_PREFIX, SUBJECT
from tls_smpc.contracts import LocalShare, SessionRequest
from tls_smpc.errors import BackendUnavailableError, ConfigurationError, ContractError

PACKAGE = Path(__file__).resolve().parents[1]


class ConfigurationTests(unittest.TestCase):
    def test_all_two_three_four_party_example_nodes_load(self):
        for count in (2, 3, 4):
            root = PACKAGE / "config" / ("parties-" + str(count))
            deployment = Deployment.load(root / "deployment.json")
            self.assertEqual(deployment, local_deployment(count))
            nodes = [NodeBundle(root / (p.id + ".json")) for p in deployment.cluster.participants]
            self.assertEqual([n.local.participant_id for n in nodes], [p.id for p in deployment.cluster.participants])
            self.assertEqual(len({n.local.state_dir for n in nodes}), count)
            self.assertEqual(len({n.local.key_file for n in nodes}), count)
            self.assertTrue(all(n.deployment.binding == deployment.binding and n.emp == deployment.emp for n in nodes))

    def test_paths_survive_moving_complete_configuration_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            first = Path(temporary) / "first"
            shutil.copytree(PACKAGE / "config" / "parties-3", first)
            old = NodeBundle(first / "node-2.json")
            second = Path(temporary) / "moved"
            first.rename(second)
            new = NodeBundle(second / "node-2.json")
            self.assertEqual(old.deployment.binding, new.deployment.binding)
            self.assertEqual(new.local.state_dir, second / "runtime/node-2/state")
            self.assertEqual(new.mascot_credentials_dir, second / "runtime/node-2/mascot")
            self.assertFalse(new.local.state_dir.exists())

    def test_public_config_rejects_secret_fields_and_changed_transport(self):
        base = local_deployment().to_dict()
        bad_values = []
        for key in ("recipient_address", "address_shares", "smtp_password", "party_count"):
            value = copy.deepcopy(base)
            value[key] = "not-a-public-field"
            bad_values.append(value)
        value = copy.deepcopy(base)
        value["emp_transport"]["cluster_digest"] = "f" * 64
        bad_values.append(value)
        value = copy.deepcopy(base)
        value["emp_transport"]["bases"][0]["participant_id"] = "node-3"
        bad_values.append(value)
        for value in bad_values:
            with self.assertRaises(ValueError):
                Deployment.from_dict(value)

    def test_mode_profile_counts_and_timeouts_are_not_silently_coerced(self):
        deployment = local_deployment()
        for count in (True, 1, 17, "3", 3.0):
            with self.assertRaises(ConfigurationError):
                local_deployment(count)
        for timeout in (True, 0, -1, 3601, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                replace(deployment, timeout_seconds=timeout)
        for target in (replace(deployment.target, connection_mode="direct_tls"),
                       replace(deployment.target, tls_profile="unimplemented-v1")):
            with self.assertRaises(ConfigurationError):
                replace(deployment, target=target)
        self.assertEqual(replace(deployment, timeout_seconds=600.0).binding, deployment.binding)
        self.assertEqual(local_deployment(5).cluster.party_count, 5)  # schema support, not executable support

    def test_smtp_endpoint_cannot_overlap_control_mpc_or_emp(self):
        deployment = local_deployment()
        ports = [deployment.cluster.participants[0].control_port,
                 deployment.cluster.participants[0].mpc_port, deployment.emp.channels()[0]["port"]]
        for port in ports:
            with self.assertRaises(ConfigurationError):
                replace(deployment, target=replace(deployment.target, port=port))

    def test_duplicate_json_and_foreign_node_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            duplicate = root / "duplicate.json"
            duplicate.write_text('{"schema":"one","schema":"two"}')
            with self.assertRaises(ConfigurationError):
                Deployment.load(duplicate)
            shutil.copytree(PACKAGE / "config/parties-3", root / "nodes")
            config = root / "nodes/node-1.tls.json"
            value = json.loads(config.read_text())
            value["participant_id"] = "outside-cluster"
            config.write_text(json.dumps(value))
            with self.assertRaises(ConfigurationError):
                NodeBundle(root / "nodes/node-1.json")

    def test_mail_subset_rejects_injection_and_wrong_length(self):
        self.assertEqual(MailProfile().validate_address("alice@example.test"), b"alice@example.test")
        for address in ("alice@example.test\r\nRCPT TO:<x@y.test>", "alice@example.test\0",
                        ".alice@example.test", "ali..ce@example.test", "alice.@example.test",
                        "a b@example.test", "a@EXAMPLE.test", "a@localhost", "用户@example.test",
                        "a" * 65 + "@example.test", '"alice"@example.test'):
            with self.assertRaises(ValueError):
                MailProfile().validate_address(address)
        with self.assertRaises(ContractError):
            MailProfile().validate_address("bob@example.test")
        for size in (True, 2, 255, "18"):
            with self.assertRaises(ConfigurationError):
                MailProfile(address_bytes=size)
        with self.assertRaises(ValueError):
            MailProfile(sender_address="x@y.test\r\nBcc: someone@example.test")

    def test_layout_matches_fixed_mail_bytes_without_padding_mailbox(self):
        profile = MailProfile()
        address, code = "alice@example.test", "0" * 64
        message = ("From: " + profile.sender_address + "\r\nTo: " + address + "\r\nSubject: "
                   + SUBJECT.decode() + "\r\n\r\n" + BODY_PREFIX.decode() + code + "\r\n").encode()
        layout = profile.layout()
        self.assertEqual(len(message), layout["message_bytes"])
        self.assertEqual(len(message + b".\r\n"), layout["data_with_terminator_bytes"])
        self.assertEqual(len(("RCPT TO:<" + address + ">\r\n").encode()), layout["rcpt_to_bytes"])
        self.assertEqual(len(("MAIL FROM:<" + profile.sender_address + ">\r\n").encode()), layout["mail_from_bytes"])
        raw = profile.to_dict()
        raw["challenge_encoding"] = "base64"
        with self.assertRaises(ConfigurationError):
            MailProfile.from_dict(raw)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.deployment = local_deployment()
        self.round = EmailRound(self.deployment.binding, "alice", "a" * 64, "b" * 64, "registration")

    def test_session_binds_factor_phase_purpose_user_and_enrollment(self):
        original = self.round.session(self.deployment)
        self.assertEqual(original.application, "email-challenge")
        variants = [replace(self.round, username="bob"), replace(self.round, enrollment_id="c" * 64),
                    replace(self.round, round_id="d" * 64), replace(self.round, purpose="authentication")]
        ids = {original.session_id, *(v.session(self.deployment).session_id for v in variants),
               *(self.round.session(self.deployment, phase).session_id for phase in ("format", "smtp", "verify"))}
        self.assertEqual(len(ids), 8)
        sms = SessionRequest(original.cluster, "sms-challenge", original.task_id, original.nonce,
                             original.target, original.timeout_seconds)
        self.assertNotIn(sms.session_id, ids)
        with self.assertRaises(ContractError):
            self.round.session(replace(self.deployment, mail=replace(self.deployment.mail, address_bytes=19)))
        with self.assertRaises(ContractError):
            self.round.session(self.deployment, "arbitrary")

    def test_initialization_epoch_separate_from_connection_and_rounds(self):
        init = InitializationRequest(self.deployment.binding, "e" * 64)
        self.assertNotEqual(init.session(self.deployment).session_id, init.session(self.deployment, "connect").session_id)
        self.assertNotEqual(init.session(self.deployment).session_id, self.round.session(self.deployment).session_id)
        with self.assertRaises(ContractError):
            init.session(local_deployment(2))

    def test_each_node_keeps_only_its_own_random_share_and_redacts_it(self):
        for count in (2, 3, 4):
            deployment = local_deployment(count)
            address = deployment.mail.validate_address("alice@example.test")
            # Secret sharing here is a TEST FIXTURE, not an implemented enrollment client.
            shares = [secrets.token_bytes(len(address)) for _ in range(count - 1)]
            last = bytearray(address)
            for share in shares:
                for i, value in enumerate(share):
                    last[i] ^= value
            shares.append(bytes(last))
            for participant, part in zip(deployment.cluster.participants, shares):
                profile = LocalProfile(deployment.binding, participant.id, "alice", "a" * 64,
                                       LocalShare("email-address", part))
                self.assertIs(profile.validate_for(deployment, participant.id), profile)
                summary = json.dumps(profile.public_summary())
                self.assertNotIn(part.hex(), summary)
                self.assertNotIn("alice@example.test", summary)
                self.assertNotIn(repr(part), repr(profile))
                wrong_node = "node-2" if participant.id == "node-1" else "node-1"
                with self.assertRaises(ContractError):
                    profile.validate_for(deployment, wrong_node)

    def test_wrong_share_slot_length_or_profile_state_rejected(self):
        profile = LocalProfile(self.deployment.binding, "node-1", "alice", "a" * 64,
                               LocalShare("email-address", bytes(18)))
        profile.validate_round(self.deployment, "node-1", self.round)
        with self.assertRaises(ContractError):
            profile.validate_round(self.deployment, "node-1", replace(self.round, purpose="authentication"))
        with self.assertRaises(ContractError):
            profile.validate_round(self.deployment, "node-1", replace(self.round, enrollment_id="c" * 64))
        with self.assertRaises(ContractError):
            replace(profile, address=LocalShare("email-address", bytes(17))).validate_for(self.deployment, "node-1")
        with self.assertRaises(ContractError):
            replace(profile, address=LocalShare("sms-phone", bytes(18)))
        with self.assertRaises(ContractError):
            replace(profile, state="authenticated")

    def test_response_length_recipient_and_repr(self):
        response = ClientResponse(self.round, "node-1", b"s" * 32)
        response.validate_for(self.deployment, "node-1")
        self.assertNotIn(repr(response.value), repr(response))
        with self.assertRaises(ContractError):
            response.validate_for(self.deployment, "node-2")
        for value in (b"x" * 31, b"x" * 33, "00" * 32):
            with self.assertRaises(ContractError):
                replace(response, value=value)


class InterfaceTests(unittest.TestCase):
    def test_unimplemented_backend_never_reports_readiness_or_success(self):
        deployment = local_deployment()
        init = InitializationRequest(deployment.binding, "e" * 64)
        round_ = EmailRound(deployment.binding, "alice", "a" * 64, "b" * 64, "registration")
        backend = UnavailableEmailBackend()
        with patch("socket.socket", side_effect=AssertionError("no networking in step 1")), \
                patch("subprocess.Popen", side_effect=AssertionError("no native launch in step 1")):
            for call, arg in ((backend.initialize, init), (backend.connect, init), (backend.prepare, round_),
                              (backend.begin, round_), (backend.verify, ClientResponse(round_, "node-1", bytes(32)))):
                with self.assertRaises(BackendUnavailableError):
                    call(arg)
            backend.close()
            backend.close()
        self.assertFalse(capabilities()["authentication_available"])
        self.assertEqual(capabilities()["runnable_party_counts"], [])

    def test_cli_inspection_is_read_only_and_does_not_claim_execution(self):
        with patch("socket.socket", side_effect=AssertionError("unexpected networking")), \
                patch("subprocess.Popen", side_effect=AssertionError("unexpected native launch")):
            for count in (2, 3, 4):
                root = PACKAGE / "config" / ("parties-" + str(count))
                for command, name in (("inspect", "deployment.json"), ("inspect-node", "node-1.json")):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        code = main([command, "--config", str(root / name)])
                    self.assertEqual(code, 0)
                    value = json.loads(output.getvalue())
                    self.assertEqual(value["status"], "configuration_valid")
                    self.assertEqual(value["party_count"], count)
                    self.assertFalse(value["credentials_checked"])
                    self.assertFalse(value["network_checked"])
                    self.assertFalse(value["capabilities"]["registration_available"])

    def test_cli_bad_config_is_nonzero_and_example_is_loadable(self):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(main(["example", "--parties", "1"]), 2)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("rejected", errors.getvalue())
        with redirect_stdout(output):
            self.assertEqual(main(["example", "--parties", "4"]), 0)
        self.assertEqual(Deployment.from_dict(json.loads(output.getvalue())).cluster.party_count, 4)


if __name__ == "__main__":
    unittest.main()
