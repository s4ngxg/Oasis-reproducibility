#!/usr/bin/env python3
"""Report the extra independent-item baseline from the six-mode AWS campaign."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

from analyze_cloud_results import (
    COMPARISONS, bootstrap_median_ci, bootstrap_seed, holm_adjust_family,
    signed_rank, validate_timing_pair,
)
from run_cloud_campaign import DEFAULT_MODES, EXPECTED_AWS_REGIONS, OVERLAPPED_MODE, sha256, source_digest


PARTICIPANTS = (5, 6, 7, 8, 16)
PAIRS = (1, 64, 128, 1024)
TRIALS, WARMUP = 20, 5
MODES = (DEFAULT_MODES[0], OVERLAPPED_MODE, *DEFAULT_MODES[1:])
CONTRASTS = ("overlapped_independent_vs_reference", "complete_method_vs_overlapped_independent")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def validate_comparator(client: dict, server: dict, protocol_hash: str, runner_hash: str) -> dict:
    if client["route"] not in EXPECTED_AWS_REGIONS:
        raise ValueError("comparator requires measured AWS routes")
    observed = (client["participants"], client["concurrent_pair_values"], client["modes"],
                client["trials"], client["warmup"])
    if observed != (list(PARTICIPANTS), list(PAIRS), list(MODES), TRIALS, WARMUP):
        raise ValueError("timing evidence does not match the six-mode comparator schedule")
    validate_timing_pair(client, server)
    for payload in (client, server):
        if (payload["environment"]["protocol_source_sha256"] != protocol_hash
                or payload["provenance"]["runner_sha256"] != runner_hash):
            raise ValueError("comparator evidence does not match this source snapshot and runner")
    hashes = {
        "client": client["environment"]["binary_sha256"], "server": server["environment"]["binary_sha256"],
        "gateway": server["environment"]["gateway_binary_sha256"],
    }
    if any(not isinstance(h, str) or not SHA256.fullmatch(h) for h in hashes.values()):
        raise ValueError("missing comparator executable SHA-256")
    return hashes


def summarize(payload: dict, cells=None) -> tuple[list[dict], list[dict]]:
    grouped = defaultdict(dict)
    for row in payload["samples"]:
        n, p, mode, trial = (row[field] for field in ("participants", "concurrent_pairs", "mode", "trial"))
        key = (n, p, mode)
        metric = "critical_arc_wall_ns" if p == 1 else "stage_wall_ns"
        value = row[metric]
        if (n not in PARTICIPANTS or p not in PAIRS or mode not in MODES or type(trial) is not int
                or trial in grouped[key] or type(value) is not int or value <= 0):
            raise ValueError("invalid or duplicate comparator timing sample")
        grouped[key][trial] = value
    summaries, effects = [], []
    for n in PARTICIPANTS:
        for p in PAIRS:
            if cells is not None and (n, p) not in cells:
                continue
            cell = {
                "route": payload["route"], "campaign_id": payload["campaign_id"],
                "participants": n, "items_per_arc": 2 * n - 1, "concurrent_pairs": p,
                "timing_field": "critical_arc_wall_ns" if p == 1 else "stage_wall_ns", "paired_trials": TRIALS,
            }
            for mode in MODES:
                times = grouped[n, p, mode]
                if set(times) != set(range(TRIALS)):
                    raise ValueError("incomplete comparator trial pairing")
                summaries.append({**cell, "mode": mode, "median_ms": median(times.values()) / 1e6})
            for contrast in CONTRASTS:
                baseline, candidate = COMPARISONS[contrast]
                base, new = grouped[n, p, baseline], grouped[n, p, candidate]
                difference = [base[t] - new[t] for t in range(TRIALS)]
                relative = [100 * difference[t] / base[t] for t in range(TRIALS)]
                milliseconds = [d / 1e6 for d in difference]
                seed = (cell["campaign_id"], cell["route"], n, p, contrast, cell["timing_field"])
                pvalue, effect = signed_rank(difference)
                effects.append({
                    **cell, "comparison": contrast, "baseline": baseline, "candidate": candidate,
                    "median_reduction_pct": median(relative),
                    "median_reduction_ci95_pct": bootstrap_median_ci(
                        relative, bootstrap_seed(*seed, "median-reduction")),
                    "median_difference_ms": median(milliseconds),
                    "median_difference_ci95_ms": bootstrap_median_ci(
                        milliseconds, bootstrap_seed(*seed, "median-difference")),
                    "wilcoxon_signed_rank_p": pvalue, "rank_biserial_effect": effect,
                    "holm_family": "comparator-one-pair" if p == 1 else "comparator-load",
                })
    return summaries, effects


def evidence_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def analyze_route(client_path: Path, server_path: Path, protocol: str, runner: str):
    # Keep only one decoded role pair resident at a time; a WAN role can exceed 800 MiB on disk.
    with client_path.open(encoding="utf-8") as source:
        client = json.load(source)
    with server_path.open(encoding="utf-8") as source:
        server = json.load(source)
    hashes = validate_comparator(client, server, protocol, runner)
    mode_rows, contrasts = summarize(client)
    return client["route"], {
        "campaign_id": client["campaign_id"], "binary_sha256": hashes,
        "client_json_sha256": evidence_sha256(client_path),
        "server_json_sha256": evidence_sha256(server_path),
    }, mode_rows, contrasts


def build_report(paths: list[tuple[Path, Path]]) -> dict:
    protocol = source_digest()
    runner = sha256(Path(__file__).with_name("run_cloud_campaign.py"))
    inputs, campaigns = {}, set()
    summaries, effects = [], []
    for client_path, server_path in paths:
        route, provenance, mode_rows, contrasts = analyze_route(client_path, server_path, protocol, runner)
        campaign = provenance["campaign_id"]
        if route in inputs or campaign in campaigns:
            raise ValueError("duplicate comparator route or reused campaign ID")
        campaigns.add(campaign)
        inputs[route] = provenance
        summaries.extend(mode_rows)
        effects.extend(contrasts)
    if set(inputs) != set(EXPECTED_AWS_REGIONS):
        raise ValueError("both comparator AWS routes are required")
    for group in ("comparator-one-pair", "comparator-load"):
        holm_adjust_family([row for row in effects if row["holm_family"] == group])
    return {
        "schema": "oasis-overlapped-comparator-aws-v1",
        "scope": "Pre-swap on matched native implementations, not an external ParaSwap deployment.",
        "effect_direction": "Positive favors the candidate named in each contrast.",
        "inference": ("Secondary within-campaign contrasts; Holm across both contrasts and routes within each "
                      "metric regime. Bootstrap intervals are paired and unadjusted."),
        "protocol_source_sha256": protocol, "runner_sha256": runner,
        "analysis_sha256": {
            name: sha256(Path(__file__).with_name(name))
            for name in (Path(__file__).name, "analyze_cloud_results.py")
        },
        "inputs": inputs, "mode_rows": summaries, "paired_effects": effects,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timing", action="append", nargs=2, type=Path, metavar=("CLIENT", "SERVER"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if len(args.timing) != len(EXPECTED_AWS_REGIONS) or args.out.exists() or args.out.is_symlink():
        parser.error("supply one role pair per route and a new output path")
    try:
        report = build_report(args.timing)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as out:
            json.dump(report, out, indent=2, allow_nan=False)
            out.write("\n")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"comparator analysis failed: {error}\n")
    print(f"wrote={args.out} rows={len(report['mode_rows'])} effects={len(report['paired_effects'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
