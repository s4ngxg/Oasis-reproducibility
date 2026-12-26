import sys
import copy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_normalized_comparator import (  # noqa: E402
    NORMALIZED_MODES,
    ordered_labels,
    paired_effects,
    summarize,
    validate_external_metadata,
)


def row(label: str, n: int, trial: int, wall: float) -> dict[str, object]:
    return {
        "label": label,
        "native_mode": NORMALIZED_MODES[label],
        "participants": n,
        "items_per_arc": 2 * n - 1,
        "trial": trial,
        "execution_order": ordered_labels(n, trial).index(label),
        "preparation_digest": f"{n * 100 + trial:064x}",
        "execution_id": n * 100 + trial,
        "curve": "secp256k1",
        "payload_bytes": 32,
        "wall_ms": wall,
        "sent_frames": 3,
        "received_frames": 3,
        "sent_bytes": 100,
        "received_bytes": 100,
        "verifier_equations": 5,
        "verifier_msm_calls": 0,
        "verifier_msm_terms": 0,
        "verifier_fallbacks": 0,
    }


class NormalizedComparatorTests(unittest.TestCase):
    def test_order_is_deterministic_and_balanced_over_a_cycle(self):
        first = ordered_labels(5, 0)
        self.assertEqual(first, ordered_labels(5, 0))
        positions = {label: set() for label in NORMALIZED_MODES}
        for trial in range(len(NORMALIZED_MODES)):
            for position, label in enumerate(ordered_labels(5, trial)):
                positions[label].add(position)
        self.assertEqual(
            positions,
            {label: set(range(len(NORMALIZED_MODES))) for label in NORMALIZED_MODES},
        )

    def test_summary_and_pairing_are_same_workload_only(self):
        rows = [
            row("paraswap-derived-optimized-independent", 3, 0, 10.0),
            row("oasis-aggregate", 3, 0, 8.0),
            row("paraswap-derived-optimized-independent", 3, 1, 11.0),
            row("oasis-aggregate", 3, 1, 9.0),
        ]
        summary = summarize(rows)
        self.assertEqual(len(summary), 2)
        effects = paired_effects(rows)
        self.assertEqual(effects[0]["paired_trials"], 2)
        self.assertAlmostEqual(
            effects[0]["median_wall_reduction_pct"], 19.0909090909
        )

    def test_external_comparison_fails_closed_on_mismatch(self):
        local = {
            "curve": "secp256k1",
            "payload_bytes": 32,
            "machine_fingerprint": "local",
        }
        result = validate_external_metadata({**local, "curve": "other"}, local)
        self.assertEqual(result["status"], "not-comparable")

    def test_missing_duplicate_or_mismatched_pairs_fail_closed(self):
        rows = [row(label, 3, 0, 10.0) for label in NORMALIZED_MODES]
        for values in ([], rows[:1], rows + rows[:1]):
            for analyze in (summarize, paired_effects):
                with self.subTest(values=values, analyze=analyze.__name__):
                    with self.assertRaises(ValueError):
                        analyze(values)
        for field, value in (("preparation_digest", "ff" * 32),
                             ("execution_id", 999), ("items_per_arc", 9),
                             ("wall_ms", float("nan")), ("wall_ms", -1),
                             ("execution_order", 9), ("native_mode", "reference-itemwise")):
            values = copy.deepcopy(rows)
            values[-1][field] = value
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    paired_effects(values)

    def test_incomplete_participant_trial_matrix_fails_closed(self):
        rows = [row(label, n, trial, 10.0)
                for n in (3, 5) for trial in (0, 1) for label in NORMALIZED_MODES]
        with self.assertRaisesRegex(ValueError, "matrix"):
            paired_effects([value for value in rows
                            if not (value["participants"] == 5 and value["trial"] == 1)])
        with self.assertRaisesRegex(ValueError, "matrix"):
            paired_effects([value for value in rows if value["trial"] == 1])

    def test_external_comparison_never_promises_speedup(self):
        local = {
            "curve": "secp256k1",
            "payload_bytes": 32,
            "machine_fingerprint": "local",
        }
        result = validate_external_metadata(local, local)
        self.assertEqual(result["status"], "mechanically-comparable")
        self.assertIn("No external latency claim", result["warning"])


if __name__ == "__main__":
    unittest.main()
