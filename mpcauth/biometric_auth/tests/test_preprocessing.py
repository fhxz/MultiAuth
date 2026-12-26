import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from biometric_auth.netem_demo import prepare_round
from biometric_auth.offline_monitor import OfflineMonitor
from biometric_auth.mpc_store import file_digest
from biometric_auth.mpc_timing import summarize_timings
from biometric_auth.preprocessing import claim
from biometric_auth.protocol import load_json, write_json


class PreparedAuthenticationTests(unittest.TestCase):
    def test_guard_persists_refill_progress_before_raising(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "offline.log"
            log.write_text("BIO_ENTER field_setup\nBIO_ENTER dabit_refill 128 997\n")
            monitor = OfflineMonitor(root, {"p0": root}, "round", 2048)
            with patch("biometric_auth.offline_monitor.memory_fields",
                       return_value={"MemAvailable": 4000000, "SwapFree": 1000}):
                monitor.sample()
            with log.open("a") as stream:
                stream.write("BIO_DABIT_BATCH 128 128 100\nBIO_ENTER limb_refill\n")
            monitor.next_sample = 0
            with patch("biometric_auth.offline_monitor.memory_fields",
                       return_value={"MemAvailable": 100000, "SwapFree": 1000}):
                with self.assertRaises(MemoryError):
                    monitor.sample()
            last = json.loads(monitor.path.read_text().splitlines()[-1])
            self.assertTrue(last["stop"])
            self.assertEqual(last["nodes"]["p0"]["completed_refills"], 1)
            self.assertEqual(last["nodes"]["p0"]["stage"], "limb_refill")

    def test_batch_is_bound_then_moved_exactly_once(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "mascot-party.x"
            binary.touch()
            batch = root / "preprocessing" / "round-1"
            data = batch / "Player-Data"
            data.mkdir(parents=True)
            (data / "P0.pem").write_bytes(b"public test fixture")
            manifest = dict(authentication=dict(round_id="round-1"), certificates={
                "P0": file_digest(data / "P0.pem")}, job_id="job-1", cluster={"servers": []},
                policy={}, programs_digest="circuit")
            ready = dict(round_id="round-1", server_id="p0", cluster=manifest["cluster"], policy={},
                         programs_digest="circuit", online_binary=file_digest(binary),
                         offline_ms=123, offline_sent_bytes=456)
            write_json(batch / "ready.json", ready)
            job = root / "job-1"
            (job / "Player-Data").mkdir(parents=True)
            with patch("biometric_auth.preprocessing.split_backend", return_value=root):
                with self.assertRaises(ValueError):
                    claim(job, root, dict(manifest, programs_digest="other"), "p0")
                self.assertFalse((batch / "consumed.json").exists())
                claim(job, root, manifest, "p0")
                self.assertFalse(data.exists())
                self.assertEqual(load_json(job / "preprocessed.json"), ready)
                with self.assertRaises(FileExistsError):
                    claim(job, root, manifest, "p0")

    def test_generation_failure_stops_peers_before_client_launch(self):
        def launch(stack, cmd):
            proc = Mock()
            proc.poll.return_value = None if "p0" in cmd else 1
            stack.callback(stopped.append, proc)
            return proc
        stopped = []
        with patch("biometric_auth.netem_demo.child", side_effect=launch):
            with self.assertRaisesRegex(RuntimeError, "p1: offline"):
                prepare_round([{"server_id": "p0"}, {"server_id": "p1"}], Path("/tmp"),
                              lambda i: [], "cfg", "certs", "round", "binary", 1)
        self.assertEqual(len(stopped), 2)

    def test_split_metrics_sum_offline_senders_and_one_online_total(self):
        results = [dict(server_id=f"p{i}", status="completed", elapsed_ms=200,
                        timing=dict(status="available", execution="file-preprocessing",
                                    offline_ms=1000+i, online_ms=50-i, offline_sent_bytes=100+i,
                                    global_data_sent_mb=1.25)) for i in range(3)]
        summary = summarize_timings(results)
        self.assertEqual(summary["execution"], "file-preprocessing")
        self.assertEqual(summary["offline_ms"], 1002)
        self.assertEqual(summary["online_ms"], 50)
        self.assertEqual(summary["server_traffic_mb"], (1_250_000+303) / 1024**2)
