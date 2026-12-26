import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_anvil_study import (  # noqa: E402
    MODES,
    ci,
    paired_reductions,
    summarize_rows,
    validate_paired_contexts,
    validate_e2e_evidence,
)


def evidence(mode: str, trial: int = 0) -> dict:
    offset = 0.0 if mode == MODES[0] else -2.0
    return {
        "schema": "oasis-anvil-e2e-v1",
        "mode": mode,
        "participants": 3,
        "public_chain": False,
        "chain": "anvil-local-ethereum",
        "chain_id": 31337,
        "preparation": {"hprep": "a" * 64},
        "lifecycle": {
            "phase": "complete",
            "outputs_exported": True,
            "preparation_digest": "a" * 64,
            "native_item_message_digest": "f" * 64,
        },
        "timing": {
            "t_pre_ms": 10.0 + trial + offset,
            "t_total_ms": 20.0 + trial + offset,
            "broadcast_receipt_ms": 1.0,
            "claim_refund_measured": False,
        },
        "transaction": {
            "receipt_status": 1,
            "tx_hash": f"0x{trial:064x}",
            "block_number": 1,
            "nonce": 0,
            "data_sha256": "e" * 64,
            "eip155_message_hash": "f" * 64,
        },
        "provenance": {
            "client_binary_sha256": "b" * 64,
            "server_binary_sha256": "c" * 64,
            "script_sha256": "d" * 64,
            "preparation_source_sha256": "1" * 64,
            "lifecycle_source_sha256": "2" * 64,
            "private_key_recorded": False,
            "public_chain": False,
        },
    }


class AnvilStudyTests(unittest.TestCase):
    def test_ci_rejects_degenerate_input(self):
        with self.assertRaises(ValueError):
            ci([1.0])

    def test_validation_requires_local_successful_receipt(self):
        validate_e2e_evidence(
            evidence(MODES[0]),
            expected_mode=MODES[0],
            expected_participants=3,
        )
        invalid = evidence(MODES[0])
        invalid["public_chain"] = True
        with self.assertRaisesRegex(ValueError, "local-chain"):
            validate_e2e_evidence(
                invalid,
                expected_mode=MODES[0],
                expected_participants=3,
            )

    def test_pairing_uses_trial_identifier(self):
        rows = []
        for trial in range(2):
            rows.extend([
                {"trial": trial, "mode": MODES[0], "timing": {"t_pre_ms": 10.0 + trial}},
                {"trial": trial, "mode": MODES[1], "timing": {"t_pre_ms": 8.0 + trial}},
            ])
        self.assertEqual(len(paired_reductions(rows, "t_pre_ms")), 2)

    def test_pairing_rejects_different_transaction_context(self):
        rows = []
        for mode in MODES:
            item = evidence(mode)
            rows.append({
                "trial": 0,
                "mode": mode,
                "preparation_digest": item["preparation"]["hprep"],
                "chain_id": item["chain_id"],
                "nonce": item["transaction"]["nonce"],
                "data_sha256": item["transaction"]["data_sha256"],
                "eip155_message_hash": item["transaction"]["eip155_message_hash"],
            })
        rows[1]["data_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "data_sha256"):
            validate_paired_contexts(rows)

    def test_summary_contains_ci_and_paired_effect(self):
        rows = []
        for trial in range(2):
            for mode in MODES:
                item = evidence(mode, trial)
                rows.append({
                    "trial": trial,
                    "mode": mode,
                    "timing": item["timing"],
                    "preparation_digest": item["preparation"]["hprep"],
                    "chain_id": item["chain_id"],
                    "nonce": item["transaction"]["nonce"],
                    "data_sha256": item["transaction"]["data_sha256"],
                    "eip155_message_hash": item["transaction"]["eip155_message_hash"],
                })
        summary = summarize_rows(rows)
        self.assertIn("paired_median_reduction_ci95_pct", summary["t_pre_ms"])
        self.assertGreater(summary["t_pre_ms"]["paired_median_reduction_pct"], 0.0)


if __name__ == "__main__":
    unittest.main()
