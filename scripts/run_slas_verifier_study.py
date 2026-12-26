#!/usr/bin/env python3
"""Run the local RELIC full pre-verifier comparison from decoded inputs."""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from analyze_cloud_results import bootstrap_median_ci, bootstrap_seed


ROOT = Path(__file__).resolve().parents[1]
TPC = ROOT / "vendor" / "paraswap" / "two-party computation"
BINARY = TPC / "bin" / "slas_verifier_benchmark"
METHODS = ("slas-sritl-itemwise", "oasis-full-itemwise", "oasis-full-aggregate")


def parse_trials(stdout, count, trials, warmup):
    lines = stdout.splitlines()
    if len(lines) != len(METHODS) * trials:
        raise ValueError(f"k={count}: expected {len(METHODS) * trials} samples")
    rows = []
    for index, line in enumerate(lines):
        expected_trial, expected_position = divmod(index, len(METHODS))
        expected_method = METHODS[(expected_trial + warmup + expected_position) % len(METHODS)]
        reported_count, trial, position, method, elapsed = line.split("\t")
        if (int(reported_count), int(trial), int(position), method) != (
            count, expected_trial, expected_position, expected_method
        ) or int(elapsed) < 1:
            raise ValueError(f"k={count}: invalid native sample at row {index + 1}")
        rows.append({
            "items": count, "trial": expected_trial, "position": expected_position,
            "verifier": method, "wall_ns": int(elapsed),
        })
    return rows


def summarize(rows, count):
    summary = []
    for method in METHODS:
        values = sorted(row["wall_ns"] for row in rows if row["verifier"] == method)
        summary.append({
            "items": count, "verifier": method, "samples": len(values),
            "median_ns": statistics.median(values),
            "p95_ns": values[math.ceil(.95 * len(values)) - 1],
        })
    return summary


def paired_effects(rows, count):
    by_trial = {}
    for row in rows:
        by_trial.setdefault(row["trial"], {})[row["verifier"]] = row["wall_ns"]
    effects = []
    for baseline, candidate in (
        (METHODS[0], METHODS[1]), (METHODS[0], METHODS[2]), (METHODS[1], METHODS[2]),
    ):
        reductions = [
            100 * (sample[baseline] - sample[candidate]) / sample[baseline]
            for sample in by_trial.values()
        ]
        effects.append({
            "items": count, "baseline": baseline, "candidate": candidate,
            "median_reduction_pct": statistics.median(reductions),
            "paired_bootstrap_95pct_ci": bootstrap_median_ci(
                reductions, bootstrap_seed("slas-full-verifier", count, baseline, candidate)
            ),
        })
    return effects


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--items", default="5,9,15,31")
    parser.add_argument("--trials", type=int, default=102)
    parser.add_argument("--warmup", type=int, default=12)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        item_counts = [int(value) for value in args.items.split(",")]
    except ValueError:
        parser.error("--items must be a comma-separated list of integers")
    if len(set(item_counts)) != len(item_counts) or any(
        count not in range(3, 128, 2) for count in item_counts
    ):
        parser.error("--items must contain unique odd counts between 3 and 127")
    if not 1 <= args.trials <= 10000 or not 0 <= args.warmup <= 10000:
        parser.error("use 1 to 10000 trials and 0 to 10000 warm-up trials")
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"output already exists: {args.output}")
    if not BINARY.is_file():
        parser.error("run make native-build first")
    if args.trials % len(METHODS):
        print("note: choose a multiple of three trials for equal position counts")
    started = datetime.now(timezone.utc).isoformat()
    rows, summary, effects = [], [], []
    for count in item_counts:
        run = subprocess.run(
            [str(BINARY), str(count), str(args.trials), str(args.warmup)],
            cwd=TPC, capture_output=True, text=True,
        )
        if run.returncode:
            parser.exit(1, f"k={count}: native verifier exited {run.returncode}: {run.stderr}")
        samples = parse_trials(run.stdout, count, args.trials, args.warmup)
        rows.extend(samples)
        summary.extend(summarize(samples, count))
        effects.extend(paired_effects(samples, count))
    policy = (
        "Ephemeral heterogeneous keys, shared message digests across methods, "
        "one generated corpus reused within each k; rotating method order."
    )
    sources = [Path(__file__).resolve(), TPC / "src" / "slas_verifier_benchmark.c",
               TPC / "src" / "slas_sritl.c", TPC / "include" / "slas_sritl.h",
               TPC / "src" / "preswap_joint.c", TPC / "src" / "CMakeLists.txt"]
    report = {
        "schema": "oasis-slas-full-verifier-local-v1",
        "started_utc": started,
        "curve": "secp256k1", "backend": "RELIC",
        "comparison_source": "Wang et al., DOI 10.1109/TIFS.2026.3707794, Figures 7 and 9",
        "scope": "full pre-signature verification only, from decoded points and scalars",
        "timed": ["challenge computation", "verification equations",
                  "fresh salt and coefficient derivation for aggregate"],
        "outside_timing": ["key and nonce setup", "signing and locked signature recovery",
                           "serialization and decoding", "network", "partial verification",
                           "VTKR, ledger, and complete atomic-swap phases"],
        "workload_policy": policy,
        "trials_per_item_count": args.trials, "warmup_per_item_count": args.warmup,
        "message_bytes": 32, "items": item_counts,
        "environment": {"platform": platform.platform(), "machine": platform.machine(),
                        "affinity": sorted(os.sched_getaffinity(0))},
        "binary_sha256": hashlib.sha256(BINARY.read_bytes()).hexdigest(),
        "source_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in sources},
        "inference_scope": "Within one process and one generated corpus per k.",
        "summary": summary, "paired_effects": effects, "samples": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"wrote {len(rows)} samples to {args.output}")


if __name__ == "__main__":
    main()
