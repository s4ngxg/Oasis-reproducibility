import json
import sys
import tempfile
import unittest
from pathlib import Path

from test_native_network_manifest import evidence, result_payload

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from analyze_native_network_outcomes import summarize
from run_cloud_campaign import make_stages, stage_schedule_digest
from write_native_network_manifest import build_manifest, validate_outcomes


CAMPAIGN = "fixed-load-loss5"
ROUTE = "eu_to_us"
MODE = "reference-itemwise"


def outcomes(role, abort_warmup=False):
    plan = {"participants": [3, 5], "concurrent_pairs": [4],
            "modes": [MODE], "trials": 2, "warmup": 1}
    stages = make_stages(CAMPAIGN, plan["participants"], plan["concurrent_pairs"],
                         plan["modes"], plan["trials"], plan["warmup"])
    observed = []
    for index, stage in enumerate(stages[:1 if abort_warmup else 2]):
        aborted = abort_warmup or index == 1
        if not aborted:
            attempted, completed, failed, open_pairs = 4, 4, 0, 0
        elif role == "client":
            attempted, completed, failed, open_pairs = 3, 1, 1, 1
        else:
            attempted = completed = failed = open_pairs = None
        observed.append({
            "schedule_position": index, "mode": stage.mode, "planned_pairs": stage.concurrent_pairs,
            "items_per_arc": stage.items, "participants": stage.participants,
            "trial": stage.trial, "warmup": stage.warmup,
            "status": "aborted" if aborted else "completed", "attempted_pairs": attempted,
            "completed_pairs": completed, "failed_pairs": failed, "unconfirmed_pairs": open_pairs,
            "completed_pair_latencies": (
                [{"pair_id": i, "wall_ns": 123_000_000} for i in range(completed)]
                if role == "client" else None
            ),
        })
    return {
        "schema": "oasis-stage-outcomes-v2", "campaign_id": CAMPAIGN, "role": role, "route": ROUTE,
        "planned_stages": len(stages), "stages": observed, "measurement_plan": plan,
        "schedule_sha256": stage_schedule_digest(CAMPAIGN, ROUTE, stages),
        "service_port": 9300, "profiling_mode": "timing",
        "protocol_source_sha256": "a" * 64, "campaign_runner_sha256": "b" * 64,
        "binary_sha256": ("c" if role == "client" else "d") * 64,
    }


class NetworkOutcomesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def manifest(self, role, abort_warmup=False):
        outcome_path = self.root / f"{role}.outcomes.json"
        outcome_path.write_text(json.dumps(outcomes(role, abort_warmup)))
        tc = self.root / "server-tc.txt" if role == "server" else None
        if tc:
            tc.write_text(evidence(direction="src"))
        raw = build_manifest(None, role=role, route=ROUTE, campaign_id=CAMPAIGN,
                             profile="loss5", endpoint="server", service_port=9300, tc_path=tc,
                             outcome_path=outcome_path, exit_code=1)
        self.assertIsNone(raw["result_file"])
        path = self.root / f"{role}-manifest.json"
        path.write_text(json.dumps(raw))
        return path

    def test_failed_run_keeps_verified_and_uncertain_outcomes_and_unrun_cells(self):
        result = summarize(self.manifest("client"), self.manifest("server"))
        self.assertTrue(result["partial"])
        first, untouched = result["cells"]
        self.assertEqual(first["planned_pairs"], 8)
        self.assertEqual(first["launched_pairs"], 3)
        self.assertEqual(first["observed_nonzero_exit_pairs"], 1)
        self.assertEqual(first["launched_without_verdict_pairs"], 1)
        self.assertEqual(first["verified_pairs"], 1)
        self.assertEqual(first["median_verified_latency_ms"], 123.0)
        self.assertEqual(first["not_launched_or_not_recorded_pairs"], 5)
        self.assertEqual(untouched["not_launched_or_not_recorded_pairs"], 8)
        self.assertIsNone(untouched["verified_fraction_of_launched"])

    def test_warmup_only_abort_does_not_become_a_measured_failure(self):
        result = summarize(self.manifest("client", True), self.manifest("server", True))
        for row in result["cells"]:
            self.assertEqual(row["launched_pairs"], 0)
            self.assertEqual(row["observed_nonzero_exit_pairs"], 0)
            self.assertIsNone(row["median_verified_latency_ms"])

    def test_hash_and_schedule_mismatches_are_rejected(self):
        client_path, server_path = self.manifest("client"), self.manifest("server")
        with (self.root / "client.outcomes.json").open("a") as stream:
            stream.write("\n")
        with self.assertRaisesRegex(ValueError, "outcomes SHA-256 mismatch"):
            summarize(client_path, server_path)
        tampered = outcomes("client")
        tampered["stages"][1]["mode"] = "phase-coalesced-itemwise"
        with self.assertRaisesRegex(ValueError, "not a prefix"):
            validate_outcomes(tampered)

    def test_completed_timing_rows_must_use_the_same_verified_latencies(self):
        source = outcomes("client")
        row = source["stages"][1]
        row.update(status="completed", attempted_pairs=4, completed_pairs=4,
                   failed_pairs=0, unconfirmed_pairs=0,
                   completed_pair_latencies=[{"pair_id": i, "wall_ns": 100 + i} for i in range(4)])
        path = self.root / "client.outcomes.json"
        path.write_text(json.dumps(source))
        result = result_payload(campaign=CAMPAIGN, route=ROUTE)
        result["environment"]["binary_sha256"] = source["binary_sha256"]
        result["experiment_identity"] = {"schedule_sha256": source["schedule_sha256"]}
        result["samples"] = [{"schedule_position": 1, "arcs": row["completed_pair_latencies"]}]
        target = self.root / "client.json"
        target.write_text(json.dumps(result))
        args = dict(role="client", route=ROUTE, campaign_id=CAMPAIGN, profile="loss5",
                    endpoint="server", service_port=9300, outcome_path=path)
        self.assertEqual(build_manifest(target, **args, exit_code=1)["sample_count"], 1)
        with self.assertRaisesRegex(ValueError, "missing or aborted stages"):
            build_manifest(target, **args, exit_code=0)
        result["samples"][0]["arcs"][0]["wall_ns"] = 900
        target.write_text(json.dumps(result))
        with self.assertRaisesRegex(ValueError, "latencies and timing samples disagree"):
            build_manifest(target, **args, exit_code=1)


if __name__ == "__main__":
    unittest.main()
