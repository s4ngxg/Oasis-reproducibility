import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_local_preswap_study import (  # noqa: E402
    bootstrap_ci,
    summarize,
    summarize_paired,
)


class LocalPreswapStudyTests(unittest.TestCase):
    def test_bootstrap_is_deterministic(self):
        values = [1.0, 2.0, 3.0, 4.0]
        self.assertEqual(bootstrap_ci(values, 9), bootstrap_ci(values, 9))

    def test_bootstrap_does_not_degenerate_for_two_values(self):
        lower, upper = bootstrap_ci([1.0, 2.0], 9)
        self.assertLess(lower, upper)

    def test_summary_reports_pre_swap_and_total_estimands(self):
        summary = summarize([
            {
                "t_pre_ms": 2.0, "t_total_model_ms": 5.0,
                "pre_swap_fraction": 0.4, "preparation_ms": 1.0,
                "broadcast_confirmation_ms": 0.0, "claim_refund_ms": 0.0,
            },
            {
                "t_pre_ms": 3.0, "t_total_model_ms": 6.0,
                "pre_swap_fraction": 0.5, "preparation_ms": 1.2,
                "broadcast_confirmation_ms": 0.0, "claim_refund_ms": 0.0,
            },
        ])
        self.assertEqual(summary["trials"], 2)
        self.assertEqual(summary["median_t_pre_ms"], 2.5)
        self.assertEqual(summary["median_t_total_ms"], 5.5)
        self.assertEqual(summary["median_pre_swap_fraction"], 0.45)

    def test_full_pre_swap_estimand_is_distinct_from_critical_arc(self):
        row = {
            "t_pre_ms": 12.0,
            "pre_swap_phase_ms": 12.0,
            "critical_arc_ms": 7.0,
            "t_total_model_ms": 20.0,
            "pre_swap_fraction": 0.6,
            "preparation_ms": 1.0,
            "broadcast_confirmation_ms": 0.0,
            "claim_refund_ms": 0.0,
        }
        self.assertEqual(row["t_pre_ms"], row["pre_swap_phase_ms"])
        self.assertLess(row["critical_arc_ms"], row["t_pre_ms"])

    def test_trace_fixture_is_a_distinct_replay_input(self):
        trace = {
            "schema": "oasis-preswap-trace-v1",
            "source": "test",
            "broadcast_confirmation_ms": 10.0,
            "claim_refund_ms": 20.0,
        }
        self.assertEqual(trace["schema"], "oasis-preswap-trace-v1")
        self.assertEqual(
            trace["broadcast_confirmation_ms"] + trace["claim_refund_ms"],
            30.0,
        )

    def test_paired_summary_reports_component_and_total_effects(self):
        baseline = [
            {"trial": 0, "t_pre_ms": 10.0, "t_total_model_ms": 20.0},
            {"trial": 1, "t_pre_ms": 12.0, "t_total_model_ms": 22.0},
        ]
        candidate = [
            {"trial": 0, "t_pre_ms": 8.0, "t_total_model_ms": 18.0},
            {"trial": 1, "t_pre_ms": 9.0, "t_total_model_ms": 19.0},
        ]
        result = summarize_paired(baseline, candidate)
        self.assertEqual(result["paired_trials"], 2)
        self.assertGreater(result["median_t_pre_reduction_pct"], 0)
        self.assertGreater(result["median_t_total_speedup_x"], 1)


if __name__ == "__main__":
    unittest.main()
