import base64
from contextlib import redirect_stdout, redirect_stderr
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from paper_auth.client import main, create_random_credential
from paper_auth.console import PhaseLog, print_measurements, print_shares


class ConsoleTest(unittest.TestCase):
    def test_phase_has_wall_times_and_monotonic_elapsed(self):
        output = io.StringIO()
        with redirect_stdout(output), patch("paper_auth.console.timestamp", side_effect=["START", "END"]), \
                patch("paper_auth.console.time.perf_counter", side_effect=[10.0, 11.25]):
            phase = PhaseLog("authenticate")
            phase.finish("accepted")
        self.assertEqual(output.getvalue(), "开始认证：START\n结束认证：END\n用户认证等待时间：1250.000 毫秒\n认证结果：通过\n")

    def test_communication_sums_directions_and_counts_one_circuit(self):
        responses = [{"metrics": {"gates": 2559, "and_gates": 511, "offline_ns": off,
                                  "online_ns": on, "mpc_bytes": 150, "control_bytes": 60}}
                     for off, on in [(1000000, 3000000), (2000000, 1000000)]]
        output = io.StringIO()
        with redirect_stdout(output):
            print_measurements("authenticate", responses, 2, "rejected")
        self.assertIn("服务器间通信量：0.000401 MB", output.getvalue())
        self.assertIn("认证离线时间：2.000 毫秒", output.getvalue())
        self.assertIn("认证在线时间：3.000 毫秒", output.getvalue())
        self.assertIn("总门数 2559，其中 AND 门 511", output.getvalue())

    def test_share_output_is_exact_hex(self):
        output = io.StringIO()
        with redirect_stdout(output):
            print_shares("server-001", {"question_hash_share_b64": base64.b64encode(bytes(32)).decode(),
                "answer_hash_share_b64": base64.b64encode(bytes([255])*32).decode()}, "注册")
        self.assertIn("H(q) 分片：" + "00"*32, output.getvalue())
        self.assertIn("H(a) 分片：" + "ff"*32, output.getvalue())

    def test_cli_enroll_and_authenticate_are_compact(self):
        def acknowledge(cluster, ca_file, messages, timeout):
            return [{"server_id": s["server_id"], "status": "enrolled" if m["operation"] == "enroll" else "completed",
                     "enrollment_id": m["enrollment_id"], "round_id": m.get("round_id"),
                     "accepted": True, "job_id": "job", "circuit_digest": "digest"}
                    for s, m in zip(cluster["servers"], messages)]
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / "credential.json"
            create_random_credential(credential, 32, 32)
            for operation, label in (("enroll", "注册"), ("authenticate", "认证")):
                output, errors = io.StringIO(), io.StringIO()
                with redirect_stdout(output), redirect_stderr(errors), patch("paper_auth.client.distribute", side_effect=acknowledge):
                    code = main([operation, "--credential-file", str(credential), "--username", "alice", "--credential-id", "cred"])
                self.assertEqual(code, 0)
                log = output.getvalue()
                for expected in ("开始" + label, "结束" + label, "用户" + label + "等待时间", "用户 IP:端口", "服务器 IP:端口"):
                    self.assertIn(expected, log)
                self.assertEqual(log.count("H(q) 分片"), 3)
                self.assertEqual(log.count("H(a) 分片"), 3)
                self.assertNotIn('"responses"', log)
                self.assertEqual(errors.getvalue(), "")
                if operation == "authenticate":
                    self.assertIn("认证结果：通过", log)

    def test_failed_registration_still_finishes_without_claiming_shares(self):
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / "credential.json"
            create_random_credential(credential, 32, 32)
            output = io.StringIO()
            with redirect_stdout(output), patch("paper_auth.client.distribute", side_effect=OSError("connection failed")):
                code = main(["enroll", "--credential-file", str(credential), "--username", "alice", "--credential-id", "cred"])
            self.assertEqual(code, 2)
            self.assertIn("结束注册", output.getvalue())
            self.assertIn("用户注册等待时间", output.getvalue())
            self.assertIn("失败", output.getvalue())
            self.assertNotIn("H(q) 分片", output.getvalue())
