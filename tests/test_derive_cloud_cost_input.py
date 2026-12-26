import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from derive_cloud_cost_input import derive  # noqa: E402


def cloud_payload(role: str, campaign: str = "c") -> dict[str, object]:
    return {
        "schema": "oasis-preswap-cloud-v8",
        "role": role,
        "campaign_id": campaign,
        "route": "eu_to_us",
        "trials": 20,
        "warmup": 5,
        "participants": [3],
        "concurrent_pair_values": [1],
        "modes": ["reference-itemwise"],
        "samples": [{"trial": index} for index in range(20)],
        "runtime": {"stage_count": 25},
    }


class DeriveCloudCostInputTests(unittest.TestCase):
    def test_extracts_counts_without_inventing_cost(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = []
            for role in ("client", "server"):
                path = root / f"{role}.json"
                path.write_text(json.dumps(cloud_payload(role)), encoding="utf-8")
                paths.append(path)
            result = derive(paths)
        self.assertTrue(result["template"])
        self.assertEqual(result["campaigns"][0]["measured_runs"], 20)
        self.assertEqual(result["campaigns"][0]["warmup_runs"], 5)
        self.assertEqual(result["campaigns"][0]["roles"], ["client", "server"])
        self.assertEqual(result["campaigns"][0]["compute"][0]["quantity"], 0)
        self.assertIsNone(result["campaigns"][0]["failed_runs"])
        self.assertIsNone(result["campaigns"][0]["pilot_runs"])

    def test_mismatched_endpoint_counts_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "client.json"
            second = root / "server.json"
            first.write_text(json.dumps(cloud_payload("client")), encoding="utf-8")
            payload = cloud_payload("server")
            payload["samples"] = [{"trial": index} for index in range(19)]
            second.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incomplete campaign"):
                derive([first, second])

    def test_fractional_stage_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.json"
            payload = cloud_payload("client")
            payload["runtime"]["stage_count"] = 25.5
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid runtime.stage_count"):
                derive([path])

    def test_partial_report_does_not_invent_warmup_count(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.json"
            payload = cloud_payload("client")
            payload["samples"] = payload["samples"][:2]
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incomplete campaign"):
                derive([path])


if __name__ == "__main__":
    unittest.main()
