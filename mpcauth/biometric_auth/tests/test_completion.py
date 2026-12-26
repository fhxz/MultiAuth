import unittest
from unittest.mock import patch

from biometric_auth.client import complete_round, prepare_messages
from biometric_auth.protocol import DEFAULT_CONFIG, ProtocolError, load_cluster


class CompletionTests(unittest.TestCase):
    def setUp(self):
        self.cluster = load_cluster(DEFAULT_CONFIG)
        self.messages = prepare_messages("authenticate", self.cluster, "alice", "bio",
                                         [0.1] * 128, enrollment_id="enrolled")

    @patch("biometric_auth.client.distribute")
    def test_completion_sends_only_public_fields(self, distribute):
        distribute.return_value = [dict(job_id="task", accepted=False)] * 3
        rows = complete_round(self.cluster, {}, "ca", self.messages, 20)
        self.assertFalse(rows[0]["accepted"])
        requests = distribute.call_args.args[3]
        self.assertEqual([r["server_id"] for r in requests],
                         [n["server_id"] for n in self.cluster["servers"]])
        for req, msg in zip(requests, self.messages):
            self.assertNotIn("share_b64", req)
            self.assertEqual(req["operation"], "complete")
            self.assertEqual(req["round_id"], msg["round_id"])

    @patch("biometric_auth.client.distribute")
    def test_different_job_or_verdict_fails(self, distribute):
        for field, other in (("job_id", "other"), ("accepted", False)):
            results = [dict(job_id="task", accepted=True) for _ in self.messages]
            results[-1][field] = other
            distribute.return_value = results
            with self.assertRaisesRegex(ProtocolError, "disagree"):
                complete_round(self.cluster, {}, "ca", self.messages, 20)

    @patch("biometric_auth.client.request_server")
    @patch("biometric_auth.client.ssl.create_default_context")
    def test_missing_node_cannot_complete(self, context, request):
        def reply(endpoint, *args):
            if endpoint["server_index"] == 3:
                raise TimeoutError("timed out")
            return dict(job_id="task", accepted=True)
        request.side_effect = reply
        with self.assertRaisesRegex(ProtocolError, "bio-003"):
            complete_round(self.cluster, {}, "ca", self.messages, 1)
