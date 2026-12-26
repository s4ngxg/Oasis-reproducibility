#!/usr/bin/env python3
"""Run a small local Pre-swap timing study with transparent estimands.

This is a local diagnostic/reproduction harness.  It does not replace the
retained cloud campaign and deliberately records the full per-trial inputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from paraswap_lifecycle import Config, Lifecycle, NativePreSigningBackend  # noqa: E402


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("empty sample")
    index = min(len(ordered) - 1, max(0, math.ceil(q * len(ordered)) - 1))
    return ordered[index]


def bootstrap_ci(values: list[float], seed: int = 0, draws: int = 2000) -> tuple[float, float]:
    if not values or not all(math.isfinite(value) for value in values):
        raise ValueError("bootstrap values must be finite")
    if draws < 1:
        raise ValueError("bootstrap draws must be positive")
    if len(values) < 2:
        return values[0], values[0]
    rng = random.Random(seed)
    samples = []
    for _ in range(draws):
        draw = rng.choices(values, k=len(values))
        samples.append(statistics.median(draw))
    return percentile(samples, 0.025), percentile(samples, 0.975)


def summarize(rows: list[dict[str, float]]) -> dict[str, object]:
    t_pre = [row["t_pre_ms"] for row in rows]
    t_total = [row["t_total_model_ms"] for row in rows]
    ratio = [row["pre_swap_fraction"] for row in rows]
    median_pre_ci = bootstrap_ci(t_pre, 17)
    median_total_ci = bootstrap_ci(t_total, 23)
    median_ratio_ci = bootstrap_ci(ratio, 29)
    return {
        "trials": len(rows),
        "median_t_pre_ms": statistics.median(t_pre),
        "median_t_pre_ci95_ms": list(median_pre_ci),
        "median_t_total_ms": statistics.median(t_total),
        "median_t_total_ci95_ms": list(median_total_ci),
        "median_pre_swap_fraction": statistics.median(ratio),
        "median_pre_swap_fraction_ci95": list(median_ratio_ci),
        "min_t_pre_ms": min(t_pre),
        "max_t_pre_ms": max(t_pre),
        "median_preparation_ms": statistics.median(
            row["preparation_ms"] for row in rows
        ),
        "median_broadcast_confirmation_ms": statistics.median(
            row["broadcast_confirmation_ms"] for row in rows
        ),
        "median_claim_refund_ms": statistics.median(
            row["claim_refund_ms"] for row in rows
        ),
    }


def percent_reduction(baseline: float, candidate: float) -> float:
    if not all(math.isfinite(value) and value > 0 for value in (baseline, candidate)):
        raise ValueError("paired timings must be positive and finite")
    return 100.0 * (baseline - candidate) / baseline


def summarize_paired(
    baseline_rows: list[dict[str, float]],
    candidate_rows: list[dict[str, float]],
) -> dict[str, object]:
    baseline = {int(row["trial"]): row for row in baseline_rows}
    candidate = {int(row["trial"]): row for row in candidate_rows}
    if len(baseline) != len(baseline_rows) or len(candidate) != len(candidate_rows):
        raise ValueError("paired study contains duplicate trial IDs")
    if baseline.keys() != candidate.keys() or len(baseline) < 2:
        raise ValueError("paired study requires matching trial IDs")
    pre_reductions = []
    total_reductions = []
    total_speedups = []
    for trial in sorted(baseline):
        base = baseline[trial]
        cand = candidate[trial]
        pre_reductions.append(percent_reduction(
            base["t_pre_ms"], cand["t_pre_ms"]
        ))
        total_reductions.append(percent_reduction(
            base["t_total_model_ms"], cand["t_total_model_ms"]
        ))
        total_speedups.append(
            base["t_total_model_ms"] / cand["t_total_model_ms"]
        )
    return {
        "paired_trials": len(pre_reductions),
        "median_t_pre_reduction_pct": statistics.median(pre_reductions),
        "median_t_pre_reduction_ci95_pct": list(bootstrap_ci(pre_reductions, 31)),
        "median_t_total_reduction_pct": statistics.median(total_reductions),
        "median_t_total_reduction_ci95_pct": list(bootstrap_ci(total_reductions, 37)),
        "median_t_total_speedup_x": statistics.median(total_speedups),
        "median_t_total_speedup_ci95_x": list(bootstrap_ci(total_speedups, 41)),
        "estimand": (
            "paired baseline-minus-candidate reduction; fixed replay durations "
            "are included in both modeled totals"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--participants", type=int, default=3)
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--mode", default="batch-joint-presigning-batch-verification")
    parser.add_argument("--baseline-mode", default="reference-itemwise")
    parser.add_argument("--base-port", type=int, default=21600)
    parser.add_argument(
        "--confirmation-ms", type=float, default=0.0,
        help="recorded/replay confirmation duration added to the modeled total",
    )
    parser.add_argument(
        "--claim-refund-ms", type=float, default=0.0,
        help="recorded/replay claim/refund duration added to the modeled total",
    )
    parser.add_argument(
        "--trace-input", type=Path,
        help=(
            "JSON replay trace with broadcast_confirmation_ms and "
            "claim_refund_ms; overrides the scalar duration options"
        ),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.participants < 3 or args.trials < 2 or args.warmup < 0:
        parser.error("participants >= 3, trials >= 2, warmup >= 0 required")
    if not all(math.isfinite(value) and value >= 0 for value in
               (args.confirmation_ms, args.claim_refund_ms)):
        parser.error("confirmation and claim/refund durations must be finite and non-negative")
    trace = None
    if args.trace_input:
        trace = json.loads(args.trace_input.read_text(encoding="utf-8"))
        if trace.get("schema") != "oasis-preswap-trace-v1":
            parser.error("trace input must use oasis-preswap-trace-v1")
        try:
            args.confirmation_ms = float(trace["broadcast_confirmation_ms"])
            args.claim_refund_ms = float(trace["claim_refund_ms"])
        except (KeyError, TypeError, ValueError) as error:
            parser.error(f"trace input has invalid durations: {error}")
        if not all(math.isfinite(value) and value >= 0 for value in
                   (args.confirmation_ms, args.claim_refund_ms)):
            parser.error("trace durations must be finite and non-negative")
    if args.baseline_mode == args.mode:
        parser.error("baseline and candidate modes must differ")
    backend = NativePreSigningBackend()
    run_index = 0
    for warmup in range(args.warmup):
        for mode in (args.baseline_mode, args.mode):
            Lifecycle(Config(
                participants=args.participants, mode=mode,
                base_port=args.base_port + run_index * 10,
                seed=f"preswap-study-warmup-{warmup}",
            ), backend).run()
            run_index += 1
    rows: list[dict[str, object]] = []
    for trial in range(args.trials):
        labels = [
            ("baseline", args.baseline_mode),
            ("candidate", args.mode),
        ]
        if trial % 2:
            labels.reverse()
        for execution_order, (label, mode) in enumerate(labels):
            lifecycle = Lifecycle(Config(
                participants=args.participants, mode=mode,
                base_port=args.base_port + run_index * 10,
                seed=f"preswap-study-trial-{trial}",
            ), backend)
            run_index += 1
            started = time.monotonic_ns()
            lifecycle.prepare()
            prepared = time.monotonic_ns()
            preswap_ok = lifecycle.pre_swap()
            preswap_done = time.monotonic_ns()
            if not preswap_ok:
                lifecycle.refund("pre-swap vector incomplete")
            elif not lifecycle.share_witnesses():
                lifecycle.relock_until_refund()
                lifecycle.refund("witness sharing incomplete")
            else:
                lifecycle.swap()
            finished = time.monotonic_ns()
            report = lifecycle.report()
            report["lifecycle_wall_ns"] = finished - started
            if not report.get("outputs_exported"):
                raise RuntimeError(
                    f"local study trial {trial} mode={mode} did not complete"
                )
            lifecycle_ms = (finished - started) / 1e6
            preparation_ms = (prepared - started) / 1e6
            pre_swap_phase_ms = (preswap_done - prepared) / 1e6
            post_preswap_ms = (finished - preswap_done) / 1e6
            modeled_total_ms = (
                lifecycle_ms + args.confirmation_ms + args.claim_refund_ms
            )
            rows.append({
                "trial": trial,
                "label": label,
                "mode": mode,
                "execution_order": execution_order,
                "t_pre_ms": pre_swap_phase_ms,
                "critical_arc_ms": max(
                    float(row["wall_ns"])
                    for row in report.get("pre_swap", [])
                ) / 1e6,
                "t_total_ms": modeled_total_ms,
                "t_total_model_ms": modeled_total_ms,
                "preparation_ms": preparation_ms,
                "pre_swap_phase_ms": pre_swap_phase_ms,
                "post_preswap_ms": post_preswap_ms,
                "broadcast_confirmation_ms": args.confirmation_ms,
                "claim_refund_ms": args.claim_refund_ms,
                "pre_swap_fraction": pre_swap_phase_ms / modeled_total_ms,
            })
    baseline_rows = [row for row in rows if row["label"] == "baseline"]
    candidate_rows = [row for row in rows if row["label"] == "candidate"]
    candidate_summary = summarize(candidate_rows)  # type: ignore[arg-type]
    payload = {
        "schema": "oasis-local-preswap-study-v1",
        "participants": args.participants,
        "mode": args.mode,
        "baseline_mode": args.baseline_mode,
        "candidate_mode": args.mode,
        "warmup": args.warmup,
        "execution_order": "alternating paired counterbalance by trial",
        "trace_scope": {
            "preparation": "executed deterministic lifecycle preparation",
            "pre_swap": "executed native local Pre-swap",
            "broadcast_confirmation": (
                "caller-supplied recorded/replay duration; no public-chain transaction"
            ),
            "claim_refund": (
                "caller-supplied recorded/replay duration; no public-chain transaction"
            ),
        },
        "confirmation_ms": args.confirmation_ms,
        "claim_refund_ms": args.claim_refund_ms,
        "trace_input": ({
            "path": str(args.trace_input),
            "sha256": hashlib.sha256(
                args.trace_input.read_bytes()
            ).hexdigest(),
            "schema": trace.get("schema"),
            "source": trace.get("source", "unspecified"),
        } if args.trace_input else None),
        "summary": {
            **candidate_summary,
            "baseline": summarize(baseline_rows),  # type: ignore[arg-type]
            "candidate": candidate_summary,
            "paired_effect": summarize_paired(
                baseline_rows, candidate_rows  # type: ignore[arg-type]
            ),
        },
        "trials": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
