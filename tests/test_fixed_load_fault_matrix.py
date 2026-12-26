import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import analyze_fixed_load_fault_matrix as matrix


def fixture(route, profile):
    local = route == "loopback"
    plan = {
        "participants": matrix.PARTICIPANTS.copy(), "concurrent_pairs": [64],
        "modes": list(matrix.DEFAULT_MODES[-1:] if local else matrix.DEFAULT_MODES),
        "trials": 1 if local else 20, "warmup": 0 if local else 5,
    }
    per_cell = 64 * plan["trials"]
    return {
        "route": route, "profile": profile, "profile_endpoint": "server", "campaign_id": f"{route}-{profile}",
        "partial": False, "available_timing_context": {"client": {"runtime": {}}, "server": {"runtime": {}}},
        "comparison_context": {"measurement_plan": plan, "protocol_source_sha256": "a" * 64,
                               "campaign_runner_sha256": "b" * 64, "roles": {"server": {"binary": "c" * 64}}},
        "cells": [
            {"participants": n, "concurrent_pairs": 64, "mode": mode, "planned_pairs": per_cell,
             "launched_pairs": per_cell, "verified_pairs": per_cell, "observed_nonzero_exit_pairs": 0,
             "launched_without_verdict_pairs": 0, "not_launched_or_not_recorded_pairs": 0}
            for n in plan["participants"] for mode in plan["modes"]
        ],
    }


class FixedLoadFaultMatrixTests(unittest.TestCase):
    def test_loopback_has_three_profiles_with_four_workloads(self):
        rows = [fixture("loopback", profile) for profile in matrix.PROFILES]
        report = matrix.validate_matrix(rows, loopback=True)
        self.assertEqual(report["scope"], "loopback-regression-only")
        self.assertEqual(report["cell_count"], 12)
        self.assertEqual(report["coverage"]["verified_pairs"], 768)
        with self.assertRaisesRegex(ValueError, "unexpected route"):
            matrix.validate_matrix(rows)
        with self.assertRaisesRegex(ValueError, "all three profiles"):
            matrix.validate_matrix(rows[:2], loopback=True)
        with self.assertRaisesRegex(ValueError, "duplicate route/profile"):
            matrix.validate_matrix(rows + rows[:1], loopback=True)

    def test_aws_profiles_require_matching_settings_and_full_schedule(self):
        rows = [fixture(route, profile) for route in matrix.EXPECTED_AWS_REGIONS for profile in matrix.PROFILES]
        self.assertEqual(matrix.validate_matrix(rows)["cell_count"], 120)
        rows[0]["comparison_context"]["measurement_plan"]["warmup"] = 1
        with self.assertRaisesRegex(ValueError, "20 trials and 5 warm-ups"):
            matrix.validate_matrix(rows)
        rows[0]["comparison_context"]["measurement_plan"]["warmup"] = 5
        rows[0]["comparison_context"]["roles"]["server"]["binary"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "binaries"):
            matrix.validate_matrix(rows)
        rows[0]["comparison_context"]["roles"]["server"]["binary"] = "c" * 64
        rows[0]["available_timing_context"]["server"] = {"runtime": {"worker_count": 1}}
        with self.assertRaisesRegex(ValueError, "runtime differ"):
            matrix.validate_matrix(rows)

    def test_partial_campaign_retains_unobserved_counts(self):
        rows = [fixture("loopback", profile) for profile in matrix.PROFILES]
        rows[0]["partial"] = True
        rows[0]["available_timing_context"]["client"] = None
        rows[0]["cells"][0].update(launched_pairs=0, verified_pairs=0, not_launched_or_not_recorded_pairs=64)
        report = matrix.validate_matrix(rows, loopback=True)
        self.assertEqual(report["coverage"]["verified_pairs"], 704)
        self.assertEqual(report["coverage"]["not_launched_or_not_recorded_pairs"], 64)
        self.assertEqual(report["partial_campaigns"], [rows[0]["campaign_id"]])
        self.assertEqual(report["profiles_missing_timing_context"], [rows[0]["campaign_id"]])
