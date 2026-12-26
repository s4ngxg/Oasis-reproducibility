import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from analyze_fault_profiles import summarize  # noqa: E402


class FaultProfileTests(unittest.TestCase):
    def test_summarizes_retry_and_failure_counters(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "fault.json"
            path.write_text(json.dumps({
                "fault_profile": "burst5",
                "outputs_exported": False,
                "pre_swap": [{"retries": 2, "opening_failures": 1}],
            }))
            result = summarize(path)
        self.assertTrue(result["failed_parent"])
        self.assertEqual(result["counters"]["retries"], 2)
        self.assertEqual(result["counters"]["opening_failures"], 1)

    def test_missing_outcome_cloud_shape_and_bad_counters_are_rejected(self):
        for payload in (
            {"schema": "oasis-preswap-cloud-v8", "samples": [{"trial": 0}]},
            {"outputs_exported": "false", "pre_swap": [{"retries": 0}]},
            {"outputs_exported": False, "pre_swap": []},
            {"outputs_exported": False, "pre_swap": [None]},
            {"outputs_exported": False, "pre_swap": [{"retries": -1}]},
            {"outputs_exported": False, "pre_swap": [{"retries": True}]},
        ):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "fault.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ValueError):
                    summarize(path)


if __name__ == "__main__":
    unittest.main()
