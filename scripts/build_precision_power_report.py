#!/usr/bin/env python3
"""Build a transparent precision/MDE report from paired analysis JSON."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path

from scipy.stats import norm

from analyze_cloud_results import (
    SCIENTIFIC_HYPOTHESES, apply_holm_families, signed_rank,
)
from build_final_experiment_report import timing_profile


MECHANISM_COMPARISONS = (
    "batch_verification_with_batch_joint_presigning",
    "batch_joint_presigning_vs_phase_coalesced_aggregate",
)
SIMULATION_DOMAIN = "OASIS-WILCOXON-POWER-v1"


def normal_quantile(probability: float) -> float:
    if not 0.0 < probability < 1.0:
        raise ValueError("probability must be in (0,1)")
    return float(norm.ppf(probability))


def raw_differences(row: dict) -> list[float]:
    values = row.get("raw_paired_differences_ms", [])
    if isinstance(values, str):
        values = json.loads(values)
    if not isinstance(values, list) or any(isinstance(value, bool) for value in values):
        raise ValueError("raw_paired_differences_ms must be a numeric list")
    try:
        result = [float(value) for value in values]
    except (TypeError, ValueError) as error:
        raise ValueError("paired differences must be numeric") from error
    if len(result) < 2 or not all(math.isfinite(value) for value in result):
        raise ValueError("each row needs at least two finite paired differences")
    if row.get("paired_trials", len(result)) != len(result):
        raise ValueError("paired_trials does not match paired differences")
    return result


def load_rows(paths: list[Path]) -> list[dict]:
    rows: list[dict] = []
    seen = set()
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        route = payload.get("route")
        campaign_id = payload.get("campaign_id")
        source_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        effects = payload.get("paired_effects")
        if not isinstance(effects, list) or not effects:
            raise ValueError(f"{path}: no paired effects")
        for source_row in effects:
            if not isinstance(source_row, dict):
                raise ValueError(f"{path}: paired effect must be an object")
            row = dict(source_row)
            row.setdefault("route", route)
            row.setdefault("campaign_id", campaign_id)
            row.setdefault("campaign_profile", timing_profile(payload))
            row["source_path"] = str(path)
            row["source_sha256"] = source_sha256
            key = (row.get("route"), row.get("campaign_id"),
                   row.get("participants"), row.get("concurrent_pairs"),
                   row.get("comparison"))
            if key in seen:
                raise ValueError(f"duplicate paired-effect cell: {key}")
            seen.add(key)
            raw_differences(row)
            rows.append(row)
    return rows


def monte_carlo_ci(successes: int, rounds: int) -> list[float]:
    """Wilson interval for simulation error, not deployment uncertainty."""
    z = normal_quantile(0.975)
    rate = successes / rounds
    denominator = 1 + z * z / rounds
    center = (rate + z * z / (2 * rounds)) / denominator
    half = z * math.sqrt(rate * (1 - rate) / rounds +
                         z * z / (4 * rounds * rounds)) / denominator
    return [max(0.0, center - half), min(1.0, center + half)]


def simulate_power(rows: list[dict], shifts_ms: list[float],
                   sample_sizes: list[int], rounds: int, seed: int,
                   alpha: float = 0.05) -> list[dict]:
    """Conditional location-shift planning with the primary Wilcoxon/Holm code.

    Null noise resamples median-centered differences with independent random
    signs. Workload cells are simulated independently; this is an explicit
    planning model, not estimated power for repeated deployments.
    """
    if (not shifts_ms or any(not math.isfinite(value) or value < 0 for value in shifts_ms)
            or len(set(shifts_ms)) != len(shifts_ms)):
        raise ValueError("simulation shifts must be unique, finite and non-negative")
    if (not sample_sizes or any(isinstance(n, bool) or not isinstance(n, int) or n < 2
                                for n in sample_sizes)
            or len(set(sample_sizes)) != len(sample_sizes)):
        raise ValueError("simulation sample sizes must be unique integers >= 2")
    if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds < 20:
        raise ValueError("simulation rounds must be an integer >= 20")
    if not 0 < alpha < 0.5:
        raise ValueError("alpha must be in (0,0.5)")
    families: dict[tuple[str, str], list[dict]] = defaultdict(list)
    seen = set()
    for row in rows:
        comparison = row.get("comparison")
        if comparison not in MECHANISM_COMPARISONS:
            continue
        p = row.get("concurrent_pairs")
        if isinstance(p, bool) or not isinstance(p, int) or p < 1:
            raise ValueError("concurrent_pairs must be a positive integer")
        if row.get("campaign_profile") == "load" and p == 1:
            continue
        key = (row.get("route"), row.get("participants"), p, comparison)
        if key in seen:
            raise ValueError(f"duplicate simulation cell: {key}")
        seen.add(key)
        families[("primary" if p == 1 else "high-load", comparison)].append(row)
    if not families:
        raise ValueError("no H1/H2 paired effects for simulation")
    output = []
    for (regime, comparison), members in sorted(families.items()):
        members.sort(key=lambda row: (str(row.get("route")), int(row["participants"]),
                                     int(row["concurrent_pairs"])))
        residuals = []
        for row in members:
            values = raw_differences(row)
            center = statistics.median(values)
            residuals.append([value - center for value in values])
        for n in sample_sizes:
            for shift in sorted(shifts_ms):
                seed_material = json.dumps([
                    SIMULATION_DOMAIN, seed, regime, comparison, n, shift,
                    [(row.get("route"), row["participants"], row["concurrent_pairs"],
                      values) for row, values in zip(members, residuals)],
                ], separators=(",", ":"))
                derived_seed = int.from_bytes(hashlib.sha256(
                    seed_material.encode("utf-8")).digest()[:8], "big")
                generator = random.Random(derived_seed)
                raw_counts = [0] * len(members)
                adjusted_counts = [0] * len(members)
                for _ in range(rounds):
                    simulated = []
                    for index, (member, noise) in enumerate(zip(members, residuals)):
                        values = [shift + generator.choice(noise) *
                                  generator.choice((-1, 1)) for _ in range(n)]
                        p_value, _ = signed_rank(values)
                        raw_counts[index] += p_value < alpha
                        simulated.append({
                            "comparison": comparison,
                            "concurrent_pairs": member["concurrent_pairs"],
                            "wilcoxon_signed_rank_p": p_value,
                        })
                    apply_holm_families(simulated)
                    for index, result in enumerate(simulated):
                        adjusted_counts[index] += result["holm_adjusted_p"] < alpha
                for index, member in enumerate(members):
                    output.append({
                        "route": member.get("route"),
                        "campaign_id": member.get("campaign_id"),
                        "source_path": member.get("source_path"),
                        "source_sha256": member.get("source_sha256"),
                        "participants": member["participants"],
                        "concurrent_pairs": member["concurrent_pairs"],
                        "comparison": comparison,
                        "holm_family": f"{regime}:{SCIENTIFIC_HYPOTHESES[comparison]}",
                        "holm_family_size": len(members),
                        "source_paired_trials": len(residuals[index]),
                        "simulated_paired_trials": n,
                        "declared_shift_ms": shift,
                        "simulation_rounds": rounds,
                        "simulation_seed": derived_seed,
                        "raw_rejection_rate": raw_counts[index] / rounds,
                        "holm_rejection_rate": adjusted_counts[index] / rounds,
                        "holm_rejection_rate_mc_ci95": monte_carlo_ci(
                            adjusted_counts[index], rounds),
                        "estimate_kind": ("modeled-null-rejection-rate" if shift == 0
                                          else "conditional-planning-power"),
                    })
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, nargs="+", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--power", type=float, default=0.80)
    parser.add_argument(
        "--target-mde-ms", type=float,
        help="optional practical target for prospective paired-trial planning",
    )
    parser.add_argument("--simulation-shifts-ms",
                        help="explicit hypothetical shift grid, e.g. 0,0.25,0.5,1")
    parser.add_argument("--simulation-sample-sizes", default="20,100")
    parser.add_argument("--simulation-rounds", type=int, default=2000)
    parser.add_argument("--simulation-seed", type=int, default=20261004)
    args = parser.parse_args()
    if not 0.5 < args.power < 1.0:
        parser.error("--power must be in (0.5,1)")
    if args.target_mde_ms is not None and (
            not math.isfinite(args.target_mde_ms) or args.target_mde_ms <= 0):
        parser.error("--target-mde-ms must be finite and positive")
    z_alpha = normal_quantile(0.975)
    z_power = normal_quantile(args.power)
    report = []
    rows = load_rows(args.input)
    for row in rows:
        differences = raw_differences(row)
        sd = statistics.stdev(differences)
        n = len(differences)
        mde_ms = (z_alpha + z_power) * sd / math.sqrt(n)
        required_n = None
        if args.target_mde_ms is not None:
            required_n = max(2, math.ceil(
                ((z_alpha + z_power) * sd / args.target_mde_ms) ** 2
            ))
        report.append({
            "route": row.get("route"),
            "campaign_id": row.get("campaign_id"),
            "source_path": row.get("source_path"),
            "source_sha256": row.get("source_sha256"),
            "participants": row.get("participants"),
            "concurrent_pairs": row.get("concurrent_pairs"),
            "comparison": row.get("comparison"),
            "metric": row.get("effect_metric"),
            "paired_trials": n,
            "paired_difference_sd_ms": sd,
            "observed_median_difference_ms": row.get("median_difference_ms"),
            "reported_median_difference_ci95_ms": row.get(
                "median_difference_ci95_ms"
            ),
            "approximate_two_sided_mde_ms": mde_ms,
            "target_mde_ms": args.target_mde_ms,
            "approximate_required_paired_trials": required_n,
            "planning_note": (
                "Normal approximation for a paired-mean prospective planning "
                "diagnostic; the paper's primary estimand remains paired median "
                "reduction and the result is not an achieved power claim."
            ),
        })
    simulation_rows = []
    if args.simulation_shifts_ms is not None:
        try:
            simulation_rows = simulate_power(
                rows, [float(value) for value in args.simulation_shifts_ms.split(",")],
                [int(value) for value in args.simulation_sample_sizes.split(",")],
                args.simulation_rounds, args.simulation_seed,
            )
        except ValueError as error:
            parser.error(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({
        "schema": "oasis-precision-power-report-v1",
        "alpha": 0.05,
        "target_power": args.power,
        "target_mde_ms": args.target_mde_ms,
        "rows": report,
        "wilcoxon_holm_simulation": {
            "enabled": bool(simulation_rows),
            "rows": simulation_rows,
            "noise_model": "independent per-cell median-centered, sign-symmetrized empirical resampling",
            "alternative_model": "the declared location shift is applied to every cell in the simulated family",
            "test": "primary signed_rank() and apply_holm_families() code; two-sided alpha=0.05",
            "family_scope": "all supplied unique H1/H2 cells across routes, separated by primary/high-load estimand; p=1 load anchors are excluded",
            "warning": (
                "Conditional sensitivity/planning only, not achieved or preregistered power. "
                "Supply the complete intended cell matrix: partial inputs simulate a smaller family. "
                "Monte Carlo CIs measure simulation error, not deployment uncertainty. "
                "A hypothetical shift grid is not a justified practical margin or equivalence test."
            ),
        },
    }, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output} rows={len(report)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
