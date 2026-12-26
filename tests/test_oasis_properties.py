import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_oasis_properties import check_report  # noqa: E402


def report(*, accepted=True, arc_indices=(0, 1, 2), item_count=5,
           error=""):
    rows = []
    for index in arc_indices:
        rows.append({
            "arc_index": index,
            "accepted": accepted,
            "item_count": item_count,
            "withdraw_items": 3,
            "relock_items": 2,
            "error": error,
            "mode": "mode",
            "preparation_digest": "a" * 64,
            "verifier_fallbacks": 0,
            "server_verifier_fallbacks": 0,
            "transport": "none",
        })
    return {
        "outputs_exported": accepted,
        "preparation_digest": "a" * 64,
        "config": {"participants": 3},
        "arcs": [{"index": index, "asset_state": "withdrawn"} for index in range(3)],
        "pre_swap": rows,
    }


class OasisPropertyValidatorTests(unittest.TestCase):
    def test_accepts_complete_canonical_report(self):
        checks = check_report(report(), True, "withdrawn", "mode")
        self.assertTrue(all(checks.values()))
        self.assertNotIn("all_transport_authenticated", checks)

    def test_rejects_missing_accepted_row_even_if_export_is_true(self):
        payload = report()
        payload["pre_swap"][1]["accepted"] = False
        with self.assertRaisesRegex(AssertionError, "accepted_rows_match_export"):
            check_report(payload, True, "withdrawn")

    def test_rejects_noncanonical_arc_order_and_item_count(self):
        payload = report(arc_indices=(1, 0, 2), item_count=7)
        with self.assertRaisesRegex(AssertionError, "canonical_arc_indices"):
            check_report(payload, True, "withdrawn")

    def test_rejects_error_on_accepted_row(self):
        payload = report(error="unexpected diagnostic")
        with self.assertRaisesRegex(AssertionError, "accepted_rows_have_no_error"):
            check_report(payload, True, "withdrawn")

    def test_allows_expected_incomplete_fault_report(self):
        payload = report(accepted=False, error="rejected")
        payload["outputs_exported"] = False
        payload["arcs"] = [{"index": index, "asset_state": "refunded"} for index in range(3)]
        checks = check_report(payload, False, "refunded")
        self.assertTrue(all(checks.values()))

    def test_missing_export_field_cannot_pass_expected_abort(self):
        payload = report(accepted=False)
        del payload["outputs_exported"]
        with self.assertRaisesRegex(AssertionError, "complete_vector_export_gate"):
            check_report(payload, False, "withdrawn")

    def test_missing_or_mistyped_fields_fail_closed(self):
        for field, value in (("accepted", "true"), ("item_count", 5.0),
                             ("arc_index", False), ("verifier_fallbacks", None),
                             ("transport", None), ("error", None)):
            with self.subTest(field=field):
                payload = report()
                payload["pre_swap"][0][field] = value
                with self.assertRaises(AssertionError):
                    check_report(payload, True, "withdrawn")

    def test_invalid_digest_and_participant_type_fail_closed(self):
        for field, value in (("digest", "not-a-digest"), ("participants", 3.1)):
            with self.subTest(field=field):
                payload = report()
                if field == "digest":
                    payload["preparation_digest"] = value
                    for row in payload["pre_swap"]:
                        row["preparation_digest"] = value
                else:
                    payload["config"][field] = value
                with self.assertRaises(AssertionError):
                    check_report(payload, True, "withdrawn")

    def test_transport_authentication_requires_boolean_true(self):
        payload = report()
        for row in payload["pre_swap"]:
            row.update(transport="tcp", transport_authenticated="true",
                       transport_completed=True)
        with self.assertRaisesRegex(AssertionError, "all_transport_authenticated"):
            check_report(payload, True, "withdrawn")


if __name__ == "__main__":
    unittest.main()
