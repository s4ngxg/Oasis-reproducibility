import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import analyze_h2_rerun as h2


def fixture(route, pairs, role):
    ns, trials, warmup, metric = h2.SPECS[pairs]
    binary = ("b" if role == "client" else "c") * 64
    rows = [
        {"participants": n, "mode": mode, "trial": trial, metric: (
            110_000_000 if mode == h2.BASELINE else 109_000_000 - trial * 1000),
         "process_profile": {
             "gateway": {"completion_records_written": pairs, "worker_count": 1},
             "phase_journal_cleanup": {"prune_only_after_all_records_expire": True,
                                       "worker_reports": [{"status": "retained-unexpired"}]},
         }}
        for n in ns for trial in range(trials) for mode in h2.DEFAULT_MODES
    ]
    return {
        "role": role, "route": route, "campaign_id": f"{route}-{pairs}",
        "participants": ns, "trials": trials, "warmup": warmup,
        "concurrent_pair_values": [pairs], "modes": list(h2.DEFAULT_MODES),
        "environment": {"protocol_source_sha256": "a" * 64,
                        "binary_sha256": binary, "gateway_binary_sha256": "d" * 64,
                        "aws_imds": {"available": True, "instance_id": f"i-{route}-{role}",
                                     "instance_type": "c7i.large", "ami_id": "ami-fixture",
                                     "availability_zone": h2.EXPECTED_AWS_REGIONS.get(route, {}).get(role, "") + "a",
                                     "region": h2.EXPECTED_AWS_REGIONS.get(route, {}).get(role)},
                        "pedersen_generator_probe": {"sec1_uncompressed_hex": h2.PEDERSEN_RFC9380_SEC1,
                                                      "binary_sha256": binary}},
        "transport_security": {"initiator_public_key_sha256": "1" * 64, "responder_public_key_sha256": "2" * 64},
        "provenance": {"runner_sha256": "e" * 64},
        "runtime": {"worker_phase_journal_policy": "cached-replies-no-persisted-nonce-scalars",
                    "gateway_completion_expiry": "immutable-worker-parent-deadline",
                    "service_port": 9300, "stage_count": len(ns) * (trials + warmup)},
        "samples": rows,
    }


class H2RerunTests(unittest.TestCase):
    def test_missing_pair_is_rejected_and_metric_depends_on_load(self):
        for p in h2.SPECS:
            client = fixture("eu_to_us", p, "client")
            n = client["participants"][0]
            result = h2.analyze_cell(client["samples"], client["campaign_id"], client["route"], n, p)
            self.assertEqual(result["timing_field"], h2.SPECS[p][-1])
            self.assertGreater(result["median_difference_ms"], 1)
            self.assertFalse(result["abs_median_below_diagnostic_mde"])
            rows = [row for row in client["samples"] if not (
                row["participants"] == n and row["mode"] == h2.CANDIDATE and row["trial"] == 0)]
            with self.assertRaisesRegex(ValueError, "incomplete H2 trial"):
                h2.analyze_cell(rows, client["campaign_id"], client["route"], n, p)

    @patch.object(h2, "validate_timing_pair")
    def test_stale_snapshot_or_missing_journal_is_rejected(self, validate):
        client = fixture("eu_to_us", 1, "client")
        server = fixture("eu_to_us", 1, "server")
        args = (1, "a" * 64, "e" * 64)
        self.assertEqual(h2.validate_rerun(client, server, *args)["gateway"], "d" * 64)
        validate.assert_called_once_with(client, server)
        changed = copy.deepcopy(server)
        changed["provenance"]["runner_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "source snapshot or campaign runner"):
            h2.validate_rerun(client, changed, *args)
        changed = copy.deepcopy(server)
        changed["environment"]["pedersen_generator_probe"]["binary_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "Pedersen generator probe"):
            h2.validate_rerun(client, changed, *args)
        changed = copy.deepcopy(server)
        changed["samples"][0]["process_profile"]["gateway"]["completion_records_written"] = 0
        with self.assertRaisesRegex(ValueError, "incomplete native journal"):
            h2.validate_rerun(client, changed, *args)
        changed = {**client, "route": "loopback"}
        with self.assertRaisesRegex(ValueError, "measured AWS route"):
            h2.validate_rerun(changed, server, *args)

    @patch.object(h2, "validate_timing_pair")
    @patch.object(h2, "source_digest", return_value="a" * 64)
    @patch.object(h2, "sha256", return_value="e" * 64)
    @patch.object(h2, "bootstrap_median_ci", return_value=[1.0, 1.1])
    def test_complete_two_route_matrix_uses_two_distinct_holm_families(self, *_):
        with tempfile.TemporaryDirectory() as directory:
            matrix = {p: [] for p in h2.SPECS}
            for p in matrix:
                for route in ("sg_to_us", "eu_to_us"):
                    paths = []
                    for role in ("client", "server"):
                        path = Path(directory) / f"{route}-{p}-{role}.json"
                        path.write_text(json.dumps(fixture(route, p, role)))
                        paths.append(path)
                    matrix[p].append(paths)
            report = h2.build_report(matrix)
            self.assertEqual(len(report["cells"]), 12)
            self.assertEqual(set(report["deployment_context_by_route"]), set(h2.EXPECTED_AWS_REGIONS))
            self.assertEqual({row["holm_family_size"] for row in report["cells"]
                              if row["concurrent_pairs"] == 1}, {8})
            self.assertEqual({row["holm_family_size"] for row in report["cells"]
                              if row["concurrent_pairs"] == 1024}, {4})
            for changed_field in ("vm", "auth", "runtime"):
                path = matrix[1024][0][0]
                original = path.read_text()
                changed = json.loads(original)
                if changed_field == "vm":
                    changed["environment"]["aws_imds"]["instance_id"] = "i-recreated"
                elif changed_field == "auth":
                    changed["transport_security"]["responder_public_key_sha256"] = "9" * 64
                else:
                    other = matrix[1024][0][1]
                    original_other = other.read_text()
                    server = json.loads(original_other)
                    server["runtime"]["service_port"] = 9301
                    other.write_text(json.dumps(server))
                path.write_text(json.dumps(changed))
                with self.assertRaisesRegex(ValueError, "differs between H2 profiles"):
                    h2.build_report(matrix)
                path.write_text(original)
                if changed_field == "runtime":
                    other.write_text(original_other)
            matrix[1024].pop()
            with self.assertRaisesRegex(ValueError, "on both AWS routes"):
                h2.build_report(matrix)

    def test_deployment_context_requires_instance_identity_not_just_binary_hashes(self):
        client, server = (fixture("eu_to_us", 1, role) for role in ("client", "server"))
        client["environment"]["aws_imds"].pop("instance_id")
        with self.assertRaisesRegex(ValueError, "missing measured AWS instance identity"):
            h2.deployment_context(client, server)


if __name__ == "__main__":
    unittest.main()
