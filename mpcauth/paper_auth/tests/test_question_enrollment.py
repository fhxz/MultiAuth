import base64
import json
from pathlib import Path
import tempfile
import unittest

from paper_auth.client import create_random_credential, load_credential, prepare_messages
from paper_auth.protocol import PROTOCOL_VERSION
from paper_auth.server import ServerStore
from paper_auth.user_process import HASH_SIZE_BYTES, UserProcess, xor_bytes


def reconstruct(encoded_shares):
    value = bytes(HASH_SIZE_BYTES)
    for encoded in encoded_shares:
        value = xor_bytes(value, base64.b64decode(encoded, validate=True))
    return value


class QuestionAndAnswerProtocolTest(unittest.TestCase):
    def test_question_and_answer_have_independent_fresh_share_vectors(self):
        with tempfile.TemporaryDirectory() as temporary:
            credential_path = Path(temporary) / "user-credential.json"
            create_random_credential(credential_path, 32, 32)
            credential = load_credential(credential_path)

            user = UserProcess("alice", credential)
            for count in (2, 3, 4, 5):
                with self.subTest(count=count):
                    enrolled = user.prepare_shares(count)
                    authenticated = user.prepare_shares(count)
                    for shares in (enrolled, authenticated):
                        for parts, digest in ((shares.question_hash_shares, enrolled.question_hash),
                                              (shares.answer_hash_shares, enrolled.answer_hash)):
                            self.assertEqual(len(parts), count)
                            self.assertEqual(reconstruct(map(base64.b64encode, parts)), digest)
                    self.assertNotEqual(enrolled.question_hash_shares, authenticated.question_hash_shares)
                    self.assertNotEqual(enrolled.answer_hash_shares, authenticated.answer_hash_shares)

    def test_one_server_persists_only_its_question_and_answer_shares(self):
        with tempfile.TemporaryDirectory() as temporary:
            credential_path = Path(temporary) / "user-credential.json"
            create_random_credential(credential_path, 32, 32)
            credential = load_credential(credential_path)
            messages, _ = prepare_messages("enroll", "alice", "cred_1", credential, 3)
            store = ServerStore(Path(temporary) / "server-001", "server-001", 1)

            request = messages[0]
            response = store.enroll(request)
            self.assertEqual(response["status"], "enrolled")
            record = json.loads((Path(temporary) / "server-001" / "users" / "alice.json").read_text())
            self.assertEqual(record["server_id"], "server-001")
            self.assertIn("question_hash_share_b64", record)
            self.assertIn("answer_hash_share_b64", record)
            self.assertNotIn("question_hash", record)
            self.assertNotIn("answer_hash", record)
            self.assertNotIn("question", record)
            self.assertNotIn("answer", record)

            candidate_messages, _ = prepare_messages("authenticate", "alice", "cred_1", credential, 3, "round_1", request["enrollment_id"])
            candidate_response = store.authenticate(candidate_messages[0])
            self.assertEqual(candidate_response["status"], "pending_mpc")
            pending = json.loads((Path(temporary) / "server-001" / "pending" / "alice" / "round_1.json").read_text())
            self.assertEqual(pending["schema"], "paper-auth-pending-round/v2")
            self.assertEqual(pending["question_hash_share_b64"], candidate_messages[0]["question_hash_share_b64"])
            self.assertEqual(pending["answer_hash_share_b64"], candidate_messages[0]["answer_hash_share_b64"])

    def test_candidate_messages_have_the_expected_wire_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            credential_path = Path(temporary) / "user-credential.json"
            create_random_credential(credential_path, 32, 32)
            messages, metadata = prepare_messages("authenticate", "alice", "cred_1", load_credential(credential_path), 2, "round_1", "enroll_test")
            self.assertEqual(metadata["server_count"], 2)
            for message in messages:
                self.assertEqual(message["version"], PROTOCOL_VERSION)
                self.assertEqual(message["round_id"], "round_1")
                self.assertEqual(len(base64.b64decode(message["question_hash_share_b64"])), HASH_SIZE_BYTES)
                self.assertEqual(len(base64.b64decode(message["answer_hash_share_b64"])), HASH_SIZE_BYTES)


if __name__ == "__main__":
    unittest.main()
