import base64
from contextlib import redirect_stdout
from decimal import Decimal
import io
import unittest

from biometric_auth.console import print_user_vector, share_lines, vector_lines
from biometric_auth.vectors import MODULUS, pack_share


class ConsoleTests(unittest.TestCase):
    def test_all_128_values_are_numbered_without_truncation(self):
        lines = vector_lines("vector", list(range(128)))
        self.assertEqual(len(lines), 33)
        self.assertEqual(lines[1], "  [001-004] 0, 1, 2, 3")
        self.assertEqual(lines[-1], "  [125-128] 124, 125, 126, 127")
        recovered = [int(value) for line in lines[1:] for value in line.split("] ", 1)[1].split(", ")]
        self.assertEqual(recovered, list(range(128)))

    def test_original_decimal_precision_and_stage_are_preserved(self):
        vector = [Decimal("-0.12345678901234567890123456789")] * 128
        output = io.StringIO()
        with redirect_stdout(output):
            print_user_vector(vector, "authenticate")
        self.assertIn("认证候选", output.getvalue())
        self.assertEqual(output.getvalue().count(str(vector[0])), 128)

    def test_share_integers_match_encoded_values_exactly(self):
        values = [MODULUS-1-i for i in range(128)]
        lines = share_lines("bio-002", base64.b64encode(pack_share(values)).decode(), "enroll")
        self.assertIn("[bio-002] 注册向量分片", lines[0])
        recovered = [int(value) for line in lines[1:] for value in line.split("] ", 1)[1].split(", ")]
        self.assertEqual(recovered, values)

    def test_wrong_dimension_is_not_silently_truncated(self):
        for count in (0, 127, 129):
            with self.assertRaises(ValueError):
                vector_lines("vector", [0]*count)
