import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_discontinuity_profile import item_counts, ordered_modes, summarize  # noqa: E402


class DiscontinuityProfileTests(unittest.TestCase):
    def test_mode_order_is_deterministic_and_balanced_over_a_cycle(self):
        modes = ["a", "b", "c", "d"]
        self.assertEqual(ordered_modes(5, 0, modes), ordered_modes(5, 0, modes))
        positions = {mode: set() for mode in modes}
        for trial in range(len(modes)):
            for position, mode in enumerate(ordered_modes(5, trial, modes)):
                positions[mode].add(position)
        self.assertEqual(positions, {mode: set(range(len(modes))) for mode in modes})

    def test_intermediate_k_grid_is_exactly_the_requested_grid(self):
        self.assertEqual(item_counts([3, 5, 6, 7, 8, 9, 12, 16]),
                         [5, 9, 11, 13, 15, 17, 23, 31])

    def test_summary_retains_instrumentation_scope(self):
        values = [{
            "items_per_arc": 9,
            "mode": "reference-itemwise",
            "wall_ms": 10.0,
            "child_user_ms": 2.0,
            "child_system_ms": 1.0,
            "logical_sessions": 9,
            "logical_messages": 46,
            "sent_frames": 27,
            "received_frames": 28,
            "sent_bytes": 100,
            "received_bytes": 100,
            "verifier_equations": 18,
            "verifier_msm_calls": 0,
        }]
        result = summarize(values)
        self.assertEqual(result[0]["items_per_arc"], 9)
        self.assertEqual(result[0]["median_logical_sessions"], 9)
        self.assertEqual(result[0]["median_verifier_msm_calls"], 0)


if __name__ == "__main__":
    unittest.main()
