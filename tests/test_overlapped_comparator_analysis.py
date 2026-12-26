import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import analyze_overlapped_comparator as comp


def fixture(route, role):
    return {
        "route": route, "campaign_id": "comparator-" + route, "role": role,
        "participants": list(comp.PARTICIPANTS), "concurrent_pair_values": list(comp.PAIRS),
        "modes": list(comp.MODES), "trials": comp.TRIALS, "warmup": comp.WARMUP,
        "environment": {"protocol_source_sha256": "a" * 64, "binary_sha256": "b" * 64,
                        "gateway_binary_sha256": "c" * 64},
        "provenance": {"runner_sha256": "d" * 64},
        "samples": [
            {"participants": n, "concurrent_pairs": p, "trial": t, "mode": mode,
             "critical_arc_wall_ns": 20_000_000 - index * 1_000_000 + t,
             "stage_wall_ns": 80_000_000 - index * 2_000_000 + t}
            for n in comp.PARTICIPANTS for p in comp.PAIRS
            for index, mode in enumerate(comp.MODES) for t in range(comp.TRIALS)
        ],
    }


class ComparatorAnalysisTests(unittest.TestCase):
    @patch.object(comp, "validate_timing_pair")
    def test_rejects_noncomparator_schedule_and_stale_provenance(self, paired):
        client, server = (fixture("eu_to_us", role) for role in ("client", "server"))
        self.assertEqual(comp.validate_comparator(client, server, "a" * 64, "d" * 64)["gateway"], "c" * 64)
        paired.assert_called_once_with(client, server)
        with self.assertRaisesRegex(ValueError, "six-mode comparator"):
            comp.validate_comparator({**client, "modes": list(comp.DEFAULT_MODES)}, server, "a" * 64, "d" * 64)
        with self.assertRaisesRegex(ValueError, "source snapshot"):
            comp.validate_comparator(client, server, "0" * 64, "d" * 64)

    def test_requires_every_trial(self):
        payload = fixture("eu_to_us", "client")
        payload["samples"].pop()
        with patch.object(comp, "bootstrap_median_ci", return_value=[0.0, 0.0]):
            with self.assertRaisesRegex(ValueError, "incomplete comparator trial pairing"):
                comp.summarize(payload)

    @patch.object(comp, "validate_timing_pair")
    @patch.object(comp, "source_digest", return_value="a" * 64)
    @patch.object(comp, "sha256", return_value="d" * 64)
    @patch.object(comp, "bootstrap_median_ci", return_value=[0.0, 0.0])
    def test_both_routes_all_modes_and_two_holm_families(self, *_):
        with tempfile.TemporaryDirectory() as root:
            paths = []
            for route in comp.EXPECTED_AWS_REGIONS:
                client, server = (Path(root) / f"{route}-{role}.json" for role in ("client", "server"))
                for role, path in (("client", client), ("server", server)):
                    path.write_text(json.dumps(fixture(route, role)))
                paths.append((client, server))
            report = comp.build_report(paths)
            self.assertEqual(len(report["mode_rows"]), 240)
            self.assertEqual(len(report["paired_effects"]), 80)
            for route, (client, server) in zip(comp.EXPECTED_AWS_REGIONS, paths):
                for role, path in (("client", client), ("server", server)):
                    self.assertEqual(report["inputs"][route][f"{role}_json_sha256"],
                                     hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(sum(r["mode"] == comp.OVERLAPPED_MODE for r in report["mode_rows"]), 40)
            rows = {r["concurrent_pairs"]: r for r in report["paired_effects"]
                    if r["comparison"] == comp.CONTRASTS[0]}
            self.assertEqual(rows[1]["median_difference_ms"], 1.0)
            self.assertEqual(rows[1024]["median_difference_ms"], 2.0)
            self.assertEqual(rows[1]["holm_family_size"], 20)
            self.assertEqual(rows[1024]["holm_family_size"], 60)
            self.assertEqual(rows[1]["rank_biserial_effect"], 1.0)
            with self.assertRaisesRegex(ValueError, "both comparator AWS routes"):
                comp.build_report(paths[:1])

    def test_launcher_dry_run_matches_analysis_schedule(self):
        with tempfile.TemporaryDirectory() as auth:
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/run_final_evidence_role.sh"),
                 "server", "eu_to_us", "comparator", "check-comparator-spec", auth],
                cwd=ROOT, env={**os.environ, "DRY_RUN": "1", "BASE_PORT": "9300"},
                capture_output=True, check=True, text=True, timeout=30,
            )
        schedule = json.loads(result.stdout)
        self.assertEqual(schedule["participants"], list(comp.PARTICIPANTS))
        self.assertEqual(schedule["concurrent_pair_values"], list(comp.PAIRS))
        self.assertEqual(schedule["modes"], list(comp.MODES))
        self.assertEqual((schedule["measured_trials"], schedule["warmup_trials"]), (comp.TRIALS, comp.WARMUP))
        self.assertEqual(schedule["stage_count"], len(comp.PARTICIPANTS) * len(comp.PAIRS)
                         * len(comp.MODES) * (comp.TRIALS + comp.WARMUP))
