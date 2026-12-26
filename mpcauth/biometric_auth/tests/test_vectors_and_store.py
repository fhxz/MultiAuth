import base64
import copy
from decimal import Decimal
from pathlib import Path
import tempfile
import unittest

from biometric_auth.client import generate_vector, load_vector, prepare_messages
from biometric_auth.mpc_parameters import load_policy, reference_compare
from biometric_auth.protocol import DEFAULT_CONFIG, ProtocolError, load_cluster, load_json, validate_request
from biometric_auth.server import Store
from biometric_auth.vectors import MODULUS, SCALE, synthetic_candidate, encode_vector, split_vector, pack_share, unpack_share


class VectorTests(unittest.TestCase):
    def test_synthetic_encoding_file_and_quantized_cases(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "face.json"
            generate_vector(path)
            template = load_json(path)
            self.assertEqual(len(template), 128)
            self.assertTrue(all(type(x) is float for x in template))
            self.assertLess(min(template), 0)
            self.assertGreater(max(template), 0)
            registered = encode_vector(load_vector(path))
            _, limit = load_policy()
            for case, accepted in (("same", True), ("near", True), ("far", False)):
                candidate = encode_vector(synthetic_candidate(template, case))
                self.assertEqual(candidate == registered, case == "same")
                self.assertEqual(reference_compare(registered, candidate, limit), accepted)

    def test_reconstruct_and_fresh_shares_for_multiple_counts(self):
        encoded = encode_vector([-1.25, 0.0, 0.5, 1.0] * 32)
        self.assertEqual(encoded[0], (-81920) % MODULUS)
        for count in (2, 3, 5):
            with self.subTest(count=count):
                shares = split_vector(encoded, count)
                self.assertEqual([sum(s[j] for s in shares) % MODULUS for j in range(128)], encoded)
                self.assertNotEqual(shares, split_vector(encoded, count))
                self.assertTrue(all(unpack_share(pack_share(s)) == s for s in shares))
                self.assertTrue(all(len(pack_share(s)) == 2048 for s in shares))

    def test_dimension_finite_numeric_and_bounds(self):
        for vector in ([0]*127, [0]*129, {}, [True]*128, ["0"]*128, [float("nan")]*128,
                       [float("inf")]*128, [8]*128, [-8]*128, [1e200]*128):
            with self.subTest(value=str(vector)[:30]), self.assertRaises(ValueError):
                encode_vector(vector)
        self.assertEqual(encode_vector([Decimal("0.5")]*128), [SCALE//2]*128)
        self.assertEqual(encode_vector([Decimal(1)/(2*SCALE)]*128), [0]*128)  # ties to even

    def test_share_range_not_biometric_component_range(self):
        # Shares are random field elements: a large share can encode a small secret.
        self.assertEqual(unpack_share(pack_share([MODULUS-1]*128)), [MODULUS-1]*128)
        for raw in (b"", bytes(2047), MODULUS.to_bytes(16, "big")*128):
            with self.assertRaises(ValueError):
                unpack_share(raw)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.cluster = load_cluster(DEFAULT_CONFIG)
        self.root = Path(self.temporary.name)
        self.store = Store(self.root, self.cluster, self.cluster["servers"][0])
        self.enrollment = prepare_messages("enroll", self.cluster, "alice", "bio_1", [0.25]*128)
        self.batch = self.enrollment[0]["enrollment_id"]

    def candidate(self, vector=None, round_id="round_1"):
        return prepare_messages("authenticate", self.cluster, "alice", "bio_1",
                                vector or [0.5]*128, self.batch, round_id)[0]

    def test_registration_and_candidate_are_separate_and_persistent(self):
        self.assertEqual(self.store.handle(self.enrollment[0])["status"], "enrolled")
        path = self.store.registration_path("alice", "bio_1")
        before = path.read_bytes()
        message = self.candidate()
        response = self.store.handle(message)
        self.assertEqual(response["status"], "pending_comparison")
        self.assertIsNone(response["accepted"])
        self.assertNotIn("share_b64", response)
        restarted = Store(self.root, self.cluster, self.cluster["servers"][0])
        self.assertEqual(restarted.handle(message)["status"], "already_pending")
        self.assertEqual(path.read_bytes(), before)
        record = load_json(path)
        self.assertEqual(record["share_b64"], self.enrollment[0]["share_b64"])
        self.assertNotIn("vector", record)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_overwrite_batch_and_reused_round_checks(self):
        self.store.handle(self.enrollment[0])
        self.assertEqual(self.store.handle(self.enrollment[0])["status"], "already_enrolled")
        self.store.handle(self.candidate())
        with self.assertRaises(ProtocolError):
            self.store.handle(self.candidate())  # fresh random shares, same round
        old = self.store.registration_path("alice", "bio_1").read_bytes()
        malformed = copy.deepcopy(self.enrollment[0])
        malformed["share_b64"] = base64.b64encode(bytes(32)).decode()
        with self.assertRaises(ProtocolError):
            self.store.handle(malformed)
        self.assertEqual(old, self.store.registration_path("alice", "bio_1").read_bytes())
        new = prepare_messages("enroll", self.cluster, "alice", "bio_1", [0.75]*128)[0]
        self.assertEqual(self.store.handle(new)["status"], "replaced")
        with self.assertRaises(ProtocolError):
            self.store.handle(self.candidate(round_id="round_old"))
        self.batch = new["enrollment_id"]
        with self.assertRaises(ProtocolError):
            self.store.handle(self.candidate())  # old round remains bound to old registration
        self.assertEqual(self.store.handle(self.candidate(round_id="round_new"))["status"], "pending_comparison")

    def test_wrong_node_profile_cluster_and_path_rejected(self):
        for field, value in (("server_id", "bio-002"), ("server_index", 2), ("username", "../escape"),
                             ("cluster_id", "wrong"), ("encoding", {})):
            message = copy.deepcopy(self.enrollment[0])
            message[field] = value
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                self.store.handle(message)
        self.assertFalse(self.store.registration_path("alice", "bio_1").exists())

    def test_no_registration_and_no_plaintext_extras(self):
        with self.assertRaises(ProtocolError):
            self.store.handle(self.candidate())
        message = copy.deepcopy(self.enrollment[0])
        message["vector"] = [0.25]*128
        self.store.handle(message)
        self.assertNotIn("vector", load_json(self.store.registration_path("alice", "bio_1")))
