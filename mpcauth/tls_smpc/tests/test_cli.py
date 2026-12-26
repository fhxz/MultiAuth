import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[2]


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "tls_smpc", *map(str, args)],
                              cwd=PROJECT, capture_output=True, text=True, timeout=10)

    def test_generate_validate_and_exclusive_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "cluster.json"
            created = self.run_cli("generate-config", "--parties", 4, "--output", path)
            self.assertEqual(created.returncode, 0, created.stderr)
            original = path.read_bytes()
            validated = self.run_cli("validate-config", "--config", path)
            self.assertEqual(validated.returncode, 0, validated.stderr)
            result = json.loads(validated.stdout)
            self.assertEqual(result["party_count"], 4)
            self.assertEqual(result["status"], "configuration_valid")
            self.assertEqual(result["backend_status"], "not_implemented")
            refused = self.run_cli("generate-config", "--parties", 2, "--output", path)
            self.assertEqual(refused.returncode, 2)
            self.assertEqual(path.read_bytes(), original)

    def test_stdout_generation_and_invalid_count(self):
        generated = self.run_cli("generate-config", "--parties", 2)
        self.assertEqual(generated.returncode, 0, generated.stderr)
        self.assertEqual(len(json.loads(generated.stdout)["participants"]), 2)
        refused = self.run_cli("generate-config", "--parties", 1)
        self.assertEqual(refused.returncode, 2)
        self.assertEqual(refused.stdout, "")

    def test_example_node_config_and_diagnostics(self):
        result = self.run_cli("validate-config", "--config", "tls_smpc/config/local.json",
                              "--node-config", "tls_smpc/config/node-1.example.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["participant_id"], "node-1")
        self.assertNotIn("key_file", result.stdout)


if __name__ == "__main__":
    unittest.main()
