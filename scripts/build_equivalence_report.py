#!/usr/bin/env python3
"""Run a transparent paired TOST diagnostic for a declared practical margin.

The input report stores baseline-minus-candidate paired differences in
milliseconds. A positive value therefore means that the candidate is faster.
The margin is mandatory: non-significance alone is never treated as evidence
of equivalence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
from pathlib import Path

from scipy.stats import ttest_1samp


def load_rows(paths: list[Path]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        route = payload.get("route")
        campaign_id = payload.get("campaign_id")
        source_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        for source_row in payload.get("paired_effects", []):
            row = dict(source_row)
            row.setdefault("route", route)
            row.setdefault("campaign_id", campaign_id)
            row["source_path"] = str(path)
            row["source_sha256"] = source_sha256
            rows.append(row)
    return rows


def differences(row: dict[str, object]) -> list[float]:
    values = row.get("raw_paired_differences_ms", [])
    if isinstance(values, str):
        values = json.loads(values)
    if not isinstance(values, list):
        raise ValueError("raw_paired_differences_ms must be a list")
    result = [float(value) for value in values]
    if len(result) < 2 or not all(math.isfinite(value) for value in result):
        raise ValueError("each row needs at least two finite paired differences")
    return result


def tost(values: list[float], margin_ms: float, alpha: float) -> dict[str, object]:
    if len(values) < 2 or not all(math.isfinite(value) for value in values):
        raise ValueError("TOST requires at least two finite paired differences")
    if statistics.stdev(values) == 0:
        raise ValueError("TOST requires positive paired variance")
    if margin_ms <= 0 or not math.isfinite(margin_ms):
        raise ValueError("margin_ms must be finite and positive")
    if not 0 < alpha < 0.5:
        raise ValueError("alpha must be in (0, 0.5)")
    # H01: mean <= -margin; H02: mean >= +margin.
    lower = ttest_1samp(values, -margin_ms, alternative="greater")
    upper = ttest_1samp(values, margin_ms, alternative="less")
    mean = statistics.fmean(values)
    return {
        "paired_trials": len(values),
        "mean_difference_ms": mean,
        "median_difference_ms": statistics.median(values),
        "declared_margin_ms": margin_ms,
        "alpha": alpha,
        "lower_boundary_p": float(lower.pvalue),
        "upper_boundary_p": float(upper.pvalue),
        "equivalent_by_tost": bool(
            lower.pvalue < alpha and upper.pvalue < alpha
        ),
        "interpretation": (
            "Equivalence is reported only when both one-sided tests reject; "
            "this is a mean-difference TOST diagnostic, while the primary "
            "paper estimand may be a paired median."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--comparison",
                        default="batch_joint_presigning_vs_phase_coalesced_aggregate")
    parser.add_argument("--margin-ms", type=float, required=True)
    parser.add_argument("--alpha", type=float, default=0.05)
    args = parser.parse_args()

    rows = [
        row for row in load_rows(args.input)
        if row.get("comparison") == args.comparison
    ]
    if not rows:
        raise SystemExit(f"no rows found for comparison={args.comparison}")
    report_rows = []
    for row in rows:
        report_rows.append({
            "route": row.get("route"),
            "campaign_id": row.get("campaign_id"),
            "source_path": row.get("source_path"),
            "source_sha256": row.get("source_sha256"),
            "participants": row.get("participants"),
            "concurrent_pairs": row.get("concurrent_pairs"),
            "comparison": row.get("comparison"),
            **tost(differences(row), args.margin_ms, args.alpha),
        })
    payload = {
        "schema": "oasis-equivalence-tost-v1",
        "comparison": args.comparison,
        "declared_margin_ms": args.margin_ms,
        "alpha": args.alpha,
        "rows": report_rows,
        "scope": (
            "Planning/analysis diagnostic; the margin must be justified by "
            "the study design and is not inferred from the observed data."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output} rows={len(report_rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
