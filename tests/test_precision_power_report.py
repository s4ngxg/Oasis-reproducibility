import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from build_precision_power_report import (  # noqa: E402
    MECHANISM_COMPARISONS, load_rows, raw_differences, simulate_power,
)


def effect(route="eu_to_us", comparison=MECHANISM_COMPARISONS[0], pairs=64):
    return {
        "route": route,
        "campaign_id": "planning-test",
        "participants": 8,
        "concurrent_pairs": pairs,
        "comparison": comparison,
        "paired_trials": 4,
        "raw_paired_differences_ms": [-0.1, 0.1, -0.2, 0.2],
    }


class PrecisionPowerTests(unittest.TestCase):
    def test_nonfinite_short_and_mismatched_pairs_are_rejected(self):
        for values in ([1.0], [1.0, math.nan], [math.inf, 0.0], [True, 0.0]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                raw_differences({"raw_paired_differences_ms": values})
        with self.assertRaisesRegex(ValueError, "paired_trials"):
            raw_differences({**effect(), "paired_trials": 20})

    def test_empty_or_duplicate_analysis_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "analysis.json"
            path.write_text(json.dumps({"paired_effects": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "no paired effects"):
                load_rows([path])
            path.write_text(json.dumps({"paired_effects": [effect()]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate paired-effect"):
                load_rows([path, path])

    def test_simulation_uses_whole_cross_route_holm_family(self):
        rows = [effect(), effect("sg_to_us")]
        result = simulate_power(rows, [0.0, 2.0], [20, 100], 20, 42)
        self.assertEqual(result, simulate_power(list(reversed(rows)),
                                                [0.0, 2.0], [20, 100], 20, 42))
        self.assertEqual(len(result), 8)
        for row in result:
            self.assertEqual(row["holm_family_size"], 2)
            self.assertLessEqual(row["holm_rejection_rate"], row["raw_rejection_rate"])
            low, high = row["holm_rejection_rate_mc_ci95"]
            self.assertLessEqual(low, row["holm_rejection_rate"] + 1e-15)
            self.assertGreaterEqual(high, row["holm_rejection_rate"] - 1e-15)
            if row["declared_shift_ms"] == 2.0:
                self.assertEqual(row["holm_rejection_rate"], 1.0)
                self.assertEqual(row["estimate_kind"], "conditional-planning-power")

    def test_h1_h2_and_primary_load_have_separate_families(self):
        rows = [effect(comparison=comparison, pairs=p)
                for comparison in MECHANISM_COMPARISONS for p in (1, 64)]
        result = simulate_power(rows, [0.0], [20], 20, 42)
        self.assertEqual(len({row["holm_family"] for row in result}), 4)
        self.assertTrue(all(row["holm_family_size"] == 1 for row in result))
        self.assertTrue(all(row["estimate_kind"] == "modeled-null-rejection-rate"
                            for row in result))

    def test_observed_effect_is_not_used_as_hypothetical_shift(self):
        row = effect()
        row["raw_paired_differences_ms"] = [3.0] * 4
        result = simulate_power([row], [0.0], [20], 20, 42)[0]
        self.assertEqual(result["holm_rejection_rate"], 0.0)

    def test_load_anchor_does_not_duplicate_primary_cell(self):
        primary = effect(pairs=1)
        anchor = {**primary, "campaign_profile": "load"}
        result = simulate_power([primary, anchor, effect(pairs=64)],
                                [0.0], [20], 20, 42)
        self.assertEqual(len(result), 2)
        self.assertTrue(all(row["holm_family_size"] == 1 for row in result))

    def test_invalid_grid_and_duplicate_cells_fail_closed(self):
        for shifts, sizes, rounds in (([math.nan], [20], 20), ([0.0], [1], 20),
                                       ([0.0], [20], 1), ([0.0, 0.0], [20], 20)):
            with self.subTest(shifts=shifts, sizes=sizes), self.assertRaises(ValueError):
                simulate_power([effect()], shifts, sizes, rounds, 42)
        with self.assertRaisesRegex(ValueError, "duplicate simulation cell"):
            simulate_power([effect(), effect()], [0.0], [20], 20, 42)
        with self.assertRaisesRegex(ValueError, "no H1/H2"):
            simulate_power([], [0.0], [20], 20, 42)


if __name__ == "__main__":
    unittest.main()
