import sys
import math
import unittest

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from build_equivalence_report import tost  # noqa: E402


class EquivalenceReportTests(unittest.TestCase):
    def test_tost_requires_both_one_sided_tests(self):
        result = tost([0.01, -0.01, 0.02, -0.02, 0.0, 0.01], 1.0, 0.05)
        self.assertTrue(result["equivalent_by_tost"])
        self.assertEqual(result["declared_margin_ms"], 1.0)

    def test_large_effect_is_not_equivalent_to_zero(self):
        result = tost([10.0, 11.0, 9.0, 10.5, 9.5], 1.0, 0.05)
        self.assertFalse(result["equivalent_by_tost"])

    def test_nonfinite_or_degenerate_tost_input_fails_closed(self):
        for values in ([1.0], [0.0, math.nan], [1.0, 1.0, 1.0]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                tost(values, 1.0, 0.05)


if __name__ == "__main__":
    unittest.main()
