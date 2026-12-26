import unittest

import compare
import network_profile as net


class PairedTest(unittest.TestCase):
    def test_unique_ports(self):
        ports = [p for n in range(3, 11) for j in range(2, n+1)
                 for i in range(1, j) for p in net.native_ports(n, i, j)]
        self.assertEqual(len(ports), len(set(ports)))
        self.assertTrue(all(8010 < p < 32768 for p in ports))

    def test_warmup_and_registration_sample_counts(self):
        runs = [{"registration_cold_ms": x} for x in [80, 82, 400]]
        samples = [dict(warmup=i == 0, user_wait_ms=x, prepare_compute_ms=None)
                   for i, x in enumerate([900, 10, 10, 20, 80])]
        median, mean, trimmed = compare.summarize({}, runs, samples)
        self.assertEqual(median["user_wait_ms"], 15)
        self.assertEqual(mean["user_wait_ms"], 30)
        self.assertEqual(trimmed["user_wait_ms"], 15)
        self.assertEqual(trimmed["registration_cold_ms"], 82)
        self.assertIsNone(mean["prepare_compute_ms"])
        self.assertIsNone(list(compare.summarize({}, runs[:2], samples))[2]["registration_cold_ms"])

    def test_queue_coverage(self):
        before = {f"1:{i:x}": 0 for i in range(1, 13)}
        after = dict.fromkeys(before, 1)
        after["1:c"] = 0
        self.assertEqual(net.verify_queues(before, after, 3, 2)[3, 2], 0)
        with self.assertRaises(RuntimeError):
            net.verify_queues(before, after, 3, 3)


if __name__ == "__main__":
    unittest.main()
