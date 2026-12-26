"""End-to-end interoperability tests on independent IP/TLS processes."""
import json
from base64 import b64decode
from pathlib import Path
import subprocess
import tempfile
import unittest

import benchmark
import biometric_dataset as data
from biometric_benchmark import collect
from compare import records


class FaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.certs = cls.root/"certs"
        cls.dataset = cls.root/"fixtures"
        subprocess.run(["bash", benchmark.ROOT.parent/"mpcauth/scripts/generate_paper_auth_test_certs.sh",
                        cls.certs, "3"], check=True)
        binaries = benchmark.build()
        cls.bins = {role: binaries["bio_"+role] for role in ("client", "server")}
        data.generate(cls.dataset, 2)
        data.verify(cls.dataset, binaries["bio_verify"], 2)

    def execute(self, reg, probe, mode="all"):
        return benchmark.execute(self.bins, 128, 2, 3, 2, 30,
                                 extra_env=dict(MULTIAUTH_CERT_DIR=str(self.certs), MULTIAUTH_BIO_MODE=mode),
                                 client_env=dict(MULTIAUTH_BIO_REGISTERED=str(reg), MULTIAUTH_BIO_CANDIDATE=str(probe)))

    def test_network_modes_and_cases(self):
        for mode, active in [("all", 3), ("threshold", 2)]:
            for case in data.CASES:
                with self.subTest(mode=mode, case=case):
                    logs = self.execute(*data.pair(self.dataset, 1, case), mode)
                    meta = dict(n=3, t=2, active=active, case=case)
                    _, rows, nodes = collect(logs, meta, 2, 1)
                    self.assertEqual(len(nodes), 2*active)
                    self.assertEqual([r["warmup"] for r in rows], [True, False])
                    self.assertTrue(all(r["accepted"] == (case != "far") for r in rows))

    def test_strict_threshold_over_tls(self):
        # Exact sums of squares yield tau-1, tau, tau+1 respectively.
        reg, probe = self.root/"zero.json", self.root/"probe.json"
        reg.write_text(json.dumps([0]*128))
        limit = data.load_policy()[1]
        for delta, xs in [(-1, [39321, 217, 9, 3, 2, 1, 1]), (0, [39321, 217, 9, 4]),
                          (1, [39321, 217, 9, 4, 1])]:
            self.assertEqual(sum(x*x for x in xs), limit+delta)
            probe.write_text(json.dumps([-x/65536 for x in xs]+[0]*(128-len(xs))))
            logs = self.execute(reg, probe)
            self.assertEqual([r["accepted"] for r in records(logs[0], "SAMPLE")], [delta < 0]*2)

    def test_invalid_template_aborts(self):
        reg, _ = data.pair(self.dataset, 1, "same")
        bad = self.root/"bad.json"
        bad.write_text(json.dumps([8]*128))
        with self.assertRaisesRegex(RuntimeError, "ABORT"):
            self.execute(reg, bad)

    def test_mpc_client_shares_same_coordinates(self):
        # These imports use the adjacent MPCAuth project loaded by biometric_dataset.
        from biometric_auth.client import prepare_messages
        from biometric_auth.vectors import unpack_share
        from biometric_auth.protocol import load_cluster, DEFAULT_CONFIG
        from biometric_auth.mpc_parameters import reference_compare

        cluster = load_cluster(DEFAULT_CONFIG)
        for case in data.CASES:
            registration_id = None
            encoded = []
            files = data.pair(self.dataset, 1, case)
            for op, path in zip(("enroll", "authenticate"), files, strict=True):
                v = data.load_vector(path)
                messages = prepare_messages(op, cluster, "alice", "bio", v, registration_id)
                registration_id = messages[0]["enrollment_id"]
                shares = [unpack_share(b64decode(m["share_b64"])) for m in messages]
                combined = [sum(column) % data.MODULUS for column in zip(*shares, strict=True)]
                self.assertEqual(combined, data.encode_vector(v))
                encoded.append(combined)
            self.assertEqual(reference_compare(*encoded, data.load_policy()[1]), case != "far")

    def test_changed_fixture_rejected(self):
        folder = self.root/"tampered"
        data.generate(folder, 1)
        reg, _ = data.pair(folder, 1, "near")
        reg.write_text("[]")
        with self.assertRaisesRegex(ValueError, "checksum"):
            data.pair(folder, 1, "near")


if __name__ == "__main__":
    unittest.main()
