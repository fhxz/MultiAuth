import csv
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tls_smpc.metrics import Recorder, measured, recording, native_metrics, mascot_metrics
from sms_auth.benchmark import aggregate_nodes, complete_measurements, distribution, summarize, write_csv
from sms_auth.profile import summarize_jobs, description


class MeasurementTests(unittest.TestCase):
    def test_context_is_opt_in_and_keeps_only_numeric_values(self):
        recorder = Recorder()
        self.assertEqual(measured("test", lambda: 42), 42)
        self.assertEqual(recorder.snapshot(), {})
        with recording(recorder):
            self.assertEqual(measured("test", lambda: b"secret"), b"secret")
            with self.assertRaises(ValueError): measured("failed", lambda: (_ for _ in ()).throw(ValueError("secret")))
        value = recorder.snapshot()
        self.assertEqual(value["test.calls"], 1)
        self.assertEqual(value["failed.calls"], 1)
        self.assertNotIn("secret", json.dumps(value))
        for bad in ("secret", True, float("nan"), float("inf"), -1):
            with self.assertRaises(ValueError): recorder.add("test", bad)

    def test_native_records_do_not_copy_other_output_and_detect_missing_phases(self):
        phases = ["transport", "setup", "preprocess_independent", "preprocess_dependent", "online"]
        raw = "private-secret-never-retained\n"+"\n".join("TLS_SMPC_METRIC "+json.dumps(dict(phase=p, seconds=0.5, sent_bytes=10)) for p in phases)
        recorder = Recorder(); native_metrics(raw, recorder)
        self.assertEqual(recorder.snapshot()["emp.measured_jobs"], 1)
        self.assertEqual(recorder.snapshot()["emp.transport.sent_bytes"], 10)
        self.assertNotIn("private-secret", json.dumps(recorder.snapshot()))
        recorder = Recorder(); native_metrics("process killed", recorder)
        self.assertEqual(recorder.snapshot()["emp.incomplete_jobs"], 1)

    def test_phase_barrier_marker_is_explicit_and_unique(self):
        recorder = Recorder(); native_metrics("TLS_SMPC_PHASE_BARRIERS v1\n", recorder)
        self.assertEqual(recorder.snapshot()["emp.phase_barrier_jobs"], 1)
        with self.assertRaises(ValueError):
            native_metrics("TLS_SMPC_PHASE_BARRIERS v1\n"*2, Recorder())

    def test_profile_uses_one_node_for_additive_accounting(self):
        def values(offline, online, process):
            return {"emp.setup.seconds": 1, "emp.preprocess_independent.seconds": offline-1,
                    "emp.preprocess_dependent.seconds": 0, "emp.online.seconds": online,
                    "process_seconds": process}
        jobs = [dict(job_id="one", name="test", group="challenge", sequence=0, and_count=10,
                     gate_count=20, nodes={"node-1": values(8, 1, 10), "node-2": values(6, 3, 11)})]
        report = summarize_jobs(jobs, ["node-1", "node-2"], 12)
        self.assertEqual(report["reference_participant"], "node-2")
        t = report["totals"]
        self.assertEqual(t["offline_seconds"], 6)  # not max(8, 6)
        self.assertEqual(t["online_seconds"], 3)
        self.assertEqual(sum(t[k] for k in ("offline_seconds", "online_seconds",
            "process_other_seconds", "pipeline_other_seconds")), 12)
        with self.assertRaises(ValueError): summarize_jobs(jobs, ["node-1", "node-2", "node-3"], 12)
        with self.assertRaises(ValueError): summarize_jobs(jobs, ["node-1", "node-2"], 5)

    def test_profile_labels_only_whitelisted_public_operation_metadata(self):
        public = {"session": {"application": "sms-delivery"}, "operation": {
            "algorithm": "tls12-prf-sha256", "label_hex": b"key expansion".hex(), "data_hex": "private"}}
        self.assertEqual(description(public), ("TLS key expansion", "tls_handshake"))
        public["operation"]["label_hex"] = b"arbitrary input".hex()
        with self.assertRaises(KeyError): description(public)

    def test_mascot_single_thread_stats_are_distinct_from_inclusive_timer(self):
        raw = ("KEX_SHARE=secret\nTime = 200 seconds\n"
            "Spent 1.25 seconds (0.1 MB, 4 rounds, 0.5 CPU seconds) on the online phase and "
            "2.5 seconds (3.5 MB, 9 rounds, 1 CPU seconds) on the preprocessing/offline phase.\n"
            "Data sent = 4.125 MB in ~12 rounds (party 0 only; use '-v' for more details)\n"
            "Global data sent = 8.25 MB (all parties)\n")
        recorder = Recorder(); mascot_metrics(raw, recorder)
        self.assertEqual(recorder.snapshot()["mascot.online.seconds"], 1.25)
        self.assertEqual(recorder.snapshot()["mascot.preprocess.seconds"], 2.5)
        self.assertEqual(recorder.snapshot()["mascot.sent_bytes_reported"], 4125000)
        self.assertEqual(recorder.snapshot()["mascot.measured_jobs"], 1)
        self.assertNotIn("secret", json.dumps(recorder.snapshot()))
        recorder = Recorder(); mascot_metrics("Time = 200 seconds", recorder)
        self.assertNotIn("mascot.online.seconds", recorder.snapshot())
        self.assertEqual(recorder.snapshot()["mascot.incomplete_jobs"], 1)

    def test_parallel_time_and_single_direction_byte_aggregation(self):
        records = [dict(schema="sms-node-metrics/v1", participant_id=node, metrics=values)
            for node, values in (("node-1", {"emp.online.seconds": 2, "control.sent_bytes": 30}),
                                 ("node-1", {"emp.online.seconds": 3, "control.sent_bytes": 40}),
                                 ("node-2", {"emp.online.seconds": 4, "control.sent_bytes": 50}))]
        totals = aggregate_nodes(records)
        self.assertEqual(totals["node_max_sum.emp.online.seconds"], 5)
        self.assertEqual(totals["node_sum.control.sent_bytes"], 120)

    def test_complete_requires_every_node_phase_and_native_measurement(self):
        records = []
        for i in (1, 2):
            for op, status in (("begin_challenge", "awaiting_response"), ("deliver_challenge", "delivered"),
                               ("verify_response", "authenticated")):
                metrics = {"native.jobs": 2, "emp.measured_jobs": 2} if op != "verify_response" else {}
                if op == "deliver_challenge": metrics["mascot.measured_jobs"] = 1
                records.append(dict(schema="sms-node-metrics/v1", participant_id="node-"+str(i), operation=op,
                    status=status, metrics=metrics))
        self.assertTrue(complete_measurements(records, 2, "success"))
        self.assertFalse(complete_measurements(records[:-1], 2, "success"))
        records[0]["metrics"]["emp.incomplete_jobs"] = 1
        self.assertFalse(complete_measurements(records, 2, "success"))
        self.assertFalse(complete_measurements(records, 2, "missing_node"))

    def test_summary_excludes_warmup_failures_and_missing_metrics(self):
        def row(value, **patches):
            return dict(parties=2, scenario="success", iteration=0, warmup=False, expectation_met=True,
                authentication_complete=True, measurement_complete=True, observed_status="authenticated",
                failure_phase=None, error_type=None, metrics={"seconds": value, "human_input_seconds": None}, **patches)
        samples = [row(1), row(3), dict(row(100), warmup=True), dict(row(200), expectation_met=False),
                   dict(row(300), measurement_complete=False)]
        group = summarize(samples)["groups"][0]
        self.assertEqual(group["attempts"], 4)
        self.assertEqual(group["performance_samples"], 2)
        self.assertEqual(group["expectation_failure_rate"], 0.25)
        self.assertEqual(group["metrics"]["seconds"]["mean"], 2)
        self.assertEqual(group["metrics"]["seconds"]["p95"], 3)
        self.assertIsNone(group["metrics"]["human_input_seconds"]["mean"])
        self.assertIsNone(distribution([1])["stdev"])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"samples.csv"
            write_csv(path, samples)
            with path.open() as source:
                rows = list(csv.DictReader(source))
            self.assertEqual(rows[0]["human_input_seconds"], "")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError): write_csv(path, samples)
