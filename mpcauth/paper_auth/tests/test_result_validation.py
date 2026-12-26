import unittest
from paper_auth.client import summarize_authentication


class ResultValidationTest(unittest.TestCase):
    def result(self, accepted=True):
        return dict(status="completed", accepted=accepted, job_id="job", round_id="round",
                    enrollment_id="enroll", circuit_digest="digest")

    def test_accept_requires_matching_bound_results(self):
        self.assertEqual(summarize_authentication([self.result(), self.result()]), ("accepted", True))
        for field in ("job_id", "round_id", "enrollment_id", "circuit_digest"):
            other = self.result()
            other[field] = "different"
            self.assertEqual(summarize_authentication([self.result(), other]), ("aborted", None))

    def test_rejection_is_distinct_from_protocol_failure(self):
        self.assertEqual(summarize_authentication([self.result(False), self.result(False)]), ("rejected", False))
        self.assertEqual(summarize_authentication([self.result(), self.result(False)]), ("aborted", None))
        self.assertEqual(summarize_authentication([dict(status="aborted", accepted=None)]), ("aborted", None))
        self.assertEqual(summarize_authentication([]), ("aborted", None))
