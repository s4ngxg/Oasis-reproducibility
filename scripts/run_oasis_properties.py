#!/usr/bin/env python3
"""Execute and record the local, machine-readable Oasis property checks."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from paraswap_lifecycle import Config, Lifecycle, NativePreSigningBackend  # noqa: E402


NATIVE_MODES = (
    "reference-itemwise",
    "phase-coalesced-itemwise",
    "batch-joint-presigning-itemwise",
    "phase-coalesced-batch-verification",
    "batch-joint-presigning-batch-verification",
)


def check_report(
    report: dict, expected_export: bool, expected_asset_state: str,
    expected_mode: str | None = None,
) -> dict[str, object]:
    if not isinstance(report, dict) or not isinstance(report.get("config"), dict):
        raise AssertionError("property report/config must be objects")
    arcs = report.get("arcs")
    rows = report.get("pre_swap")
    expected_arcs = report["config"].get("participants")
    if (type(expected_arcs) is not int or expected_arcs < 2 or
            not isinstance(arcs, list) or not isinstance(rows, list) or
            not all(isinstance(row, dict) for row in [*arcs, *rows])):
        raise AssertionError("invalid participants/arcs/pre_swap structure")
    expected_digest = report.get("preparation_digest")
    valid_digest = isinstance(expected_digest, str) and bool(
        re.fullmatch(r"[0-9a-f]{64}", expected_digest)
    )
    expected_items = 2 * expected_arcs - 1
    has_transport = any(row.get("transport") != "none" for row in rows)
    row_arc_indices = [row.get("arc_index") for row in rows]
    accepted_rows = [row for row in rows if row.get("accepted") is True]
    checks = {
        "complete_vector_export_gate": report.get("outputs_exported") is expected_export,
        "expected_arc_count": expected_arcs > 0 and len(arcs) == expected_arcs,
        "expected_result_count": expected_arcs > 0 and len(rows) == expected_arcs,
        "accepted_rows_match_export": (
            bool(rows) and all(type(row.get("accepted")) is bool for row in rows) and (
                len(accepted_rows) == expected_arcs
                if expected_export else len(accepted_rows) < expected_arcs
            )
        ),
        "canonical_arc_indices": (
            all(type(index) is int for index in row_arc_indices) and
            row_arc_indices == list(range(expected_arcs))
        ),
        "canonical_asset_arc_indices": (
            all(type(arc.get("index")) is int for arc in arcs) and
            [arc.get("index") for arc in arcs] == list(range(expected_arcs))
        ),
        "canonical_item_counts": (
            bool(rows) and all(
                all(type(row.get(field)) is int for field in
                    ("item_count", "withdraw_items", "relock_items")) and
                row.get("item_count") == expected_items and
                row.get("withdraw_items") == expected_arcs and
                row.get("relock_items") == expected_arcs - 1
                for row in rows
            )
        ),
        "accepted_rows_have_no_error": all(
            row.get("error") == "" for row in accepted_rows
        ),
        "transport_scope_present": bool(rows) and all(
            isinstance(row.get("transport"), str) and bool(row["transport"])
            for row in rows
        ),
        "preparation_digest_bound": valid_digest and bool(rows) and all(
            row.get("preparation_digest") == expected_digest for row in rows
        ),
        "arc_state_consistent": (
            bool(arcs) and all(
                arc.get("asset_state") == expected_asset_state
                for arc in arcs
            )
        ),
        "no_verifier_fallback": all(
            all(type(row.get(field)) is int and row[field] == 0 for field in
                ("verifier_fallbacks", "server_verifier_fallbacks"))
            for row in rows
        ),
    }
    if has_transport:
        checks["all_transport_authenticated"] = all(
            row.get("transport_authenticated") is True for row in rows
        )
        checks["all_transports_completed"] = all(
            row.get("transport_completed") is True for row in rows
        )
    if expected_mode is not None:
        checks["configuration_matches"] = bool(rows) and all(
            row.get("mode") == expected_mode for row in rows
        )
    if not all(checks.values()):
        failed = [name for name, passed in checks.items() if not passed]
        raise AssertionError("property checks failed: " + ", ".join(failed))
    return checks


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-port", type=int, default=21400)
    args = parser.parse_args()
    backend = NativePreSigningBackend()
    cases = [
        (f"complete-vector-{mode}", mode, None, True, "withdrawn")
        for mode in NATIVE_MODES
    ]
    cases.extend([
        ("invalid-final", "batch-joint-presigning-batch-verification", "invalid-final", False, "refunded"),
        ("witness-fault", "batch-joint-presigning-batch-verification", "witness", True, "refunded"),
    ])
    records = []
    for offset, (name, mode, fault, expected_export, expected_asset_state) in enumerate(cases):
        report = Lifecycle(Config(
            participants=3,
            mode=mode,
            base_port=args.base_port + offset * 10,
            seed=f"oasis-property-{name}",
            fault=fault or "none",
        ), backend).run()
        records.append({
            "case": name,
            "fault": fault,
            "expected_outputs_exported": expected_export,
            "checks": check_report(
                report, expected_export, expected_asset_state,
                expected_mode=mode,
            ),
            "report": report,
        })
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({
        "schema": "oasis-local-property-report-v1",
        "transport_evidence": (
            "Local native IPC lifecycle checks; these cases do not test network "
            "authentication. CURVE/ZAP is tested by test_curve_authentication.py."
        ),
        "modes": list(NATIVE_MODES),
        "configuration_matrix": [
            {
                "mode": record["report"]["config"]["mode"],
                "case": record["case"],
                "complete_vector_export": record["report"]["outputs_exported"],
                "checks_passed": all(record["checks"].values()),
            }
            for record in records if record["fault"] is None
        ],
        "cases": records,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output}")
    print("oasis local property checks: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
