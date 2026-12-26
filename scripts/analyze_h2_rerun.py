#!/usr/bin/env python3
"""Analyze H2 in the targeted native journal/RFC 9380 rerun."""

import argparse
import hashlib
import json
import math
import statistics
from pathlib import Path

from scipy.stats import norm

from analyze_cloud_results import (
    apply_holm_families, bootstrap_median_ci, bootstrap_seed, validate_timing_pair,
    signed_rank,
)
from run_cloud_campaign import DEFAULT_MODES, EXPECTED_AWS_REGIONS, PEDERSEN_RFC9380_SEC1, sha256, source_digest


BASELINE = "phase-coalesced-batch-verification"
CANDIDATE = "batch-joint-presigning-batch-verification"
COMPARISON = "batch_joint_presigning_vs_phase_coalesced_aggregate"
SPECS = {
    1: ([3, 5, 8, 16], 100, 10, "critical_arc_wall_ns"),
    1024: ([8, 16], 20, 5, "stage_wall_ns"),
}
ENDPOINT_FIELDS = (
    "hostname", "host_product_uuid", "kernel", "cpu_count", "network_interface",
    "compiler", "zeromq", "relic_build", "cmake_build_type", "cmake_c_flags",
    "cmake_release_c_flags", "socket_rmem_max", "socket_wmem_max", "tcp_rmem", "tcp_wmem",
)
IMDS_FIELDS = ("instance_id", "instance_type", "ami_id", "availability_zone", "region")


def deployment_context(client: dict, server: dict) -> dict:
    endpoints = {}
    for report in (client, server):
        role = report["role"]
        env = report["environment"]
        identity = env.get("aws_imds", {})
        if (identity.get("available") is not True or
                any(not isinstance(identity.get(key), str) or not identity[key] for key in IMDS_FIELDS) or
                identity["region"] != EXPECTED_AWS_REGIONS[report["route"]][role]):
            raise ValueError(f"{role} is missing measured AWS instance identity")
        endpoints[role] = {
            "aws_instance": {key: identity[key] for key in IMDS_FIELDS},
            "environment": {key: env.get(key) for key in ENDPOINT_FIELDS},
        }
    return {
        "endpoints": endpoints,
        "transport_security": client["transport_security"],
        # The schedule sizes differ by design. All other runtime knobs are matched.
        "runtime": {key: val for key, val in server["runtime"].items() if key != "stage_count"},
    }


def validate_rerun(client, server, pairs, source_hash, runner_hash):
    participants, trials, warmup, _ = SPECS[pairs]
    if client["route"] not in EXPECTED_AWS_REGIONS:
        raise ValueError("a measured AWS route is required")
    if (client["participants"], client["concurrent_pair_values"], client["modes"],
            client["trials"], client["warmup"]) != (
            participants, [pairs], list(DEFAULT_MODES), trials, warmup):
        raise ValueError("timing report does not match the targeted rerun workload")
    validate_timing_pair(client, server)
    hashes = {}
    for report in (client, server):
        role = report["role"]
        env = report["environment"]
        if env["protocol_source_sha256"] != source_hash or report["provenance"]["runner_sha256"] != runner_hash:
            raise ValueError("rerun does not match this source snapshot or campaign runner")
        hashes[role] = env["binary_sha256"]
        if env.get("pedersen_generator_probe") != {
            "sec1_uncompressed_hex": PEDERSEN_RFC9380_SEC1, "binary_sha256": hashes[role]
        }:
            raise ValueError(f"{role} evidence lacks a matching binary's RFC 9380 Pedersen generator probe")
    hashes["gateway"] = server["environment"]["gateway_binary_sha256"]
    if any(not isinstance(value, str) or len(value) != 64
           or any(c not in "0123456789abcdef" for c in value) for value in hashes.values()):
        raise ValueError("missing executable SHA-256 provenance")
    if (server["runtime"].get("worker_phase_journal_policy") != "cached-replies-no-persisted-nonce-scalars"
            or server["runtime"].get("gateway_completion_expiry") != "immutable-worker-parent-deadline"):
        raise ValueError("missing native journal metadata")
    for sample in server["samples"]:
        profile = sample["process_profile"]
        gateway = profile["gateway"]
        journal = profile["phase_journal_cleanup"]
        if (gateway["completion_records_written"] != pairs
                or journal["prune_only_after_all_records_expire"] is not True
                or len(journal["worker_reports"]) != gateway["worker_count"]
                or any(row["status"] not in ("retained-unexpired", "retired")
                       for row in journal["worker_reports"])):
            raise ValueError("incomplete native journal evidence")
    return hashes


def analyze_cell(rows, campaign, route, n, p):
    _, trials, _, metric = SPECS[p]
    groups = {mode: {} for mode in (BASELINE, CANDIDATE)}
    for row in rows:
        if row["participants"] != n or row["mode"] not in groups:
            continue
        bucket = groups[row["mode"]]
        trial, value = row["trial"], row[metric]
        if trial in bucket or type(value) is not int or value <= 0:
            raise ValueError("invalid or duplicate H2 latency")
        bucket[trial] = value
    if any(set(group) != set(range(trials)) for group in groups.values()):
        raise ValueError("incomplete H2 trial pairing")
    ns = [groups[BASELINE][i] - groups[CANDIDATE][i] for i in range(trials)]
    ms = [value / 1e6 for value in ns]
    percentages = [100 * value / groups[BASELINE][i] for i, value in enumerate(ns)]
    seed = (campaign, route, n, p, COMPARISON, metric)
    ci = bootstrap_median_ci(ms, bootstrap_seed(*seed, "median-difference"))
    pvalue, effect_size = signed_rank(ns)
    sd = statistics.stdev(ms)
    mde = float((norm.ppf(.975) + norm.ppf(.80)) * sd / math.sqrt(trials)) if sd else None
    median_ms = statistics.median(ms)
    return {
        "campaign_id": campaign, "route": route, "participants": n,
        "items_per_arc": 2 * n - 1, "concurrent_pairs": p, "paired_trials": trials,
        "comparison": COMPARISON, "baseline": BASELINE, "candidate": CANDIDATE,
        "timing_field": metric, "raw_paired_differences_ms": ms,
        "median_difference_ms": median_ms, "median_difference_ci95_ms": ci,
        "median_reduction_pct": statistics.median(percentages),
        "median_reduction_ci95_pct": bootstrap_median_ci(
            percentages, bootstrap_seed(*seed, "median-reduction")),
        "wilcoxon_signed_rank_p": pvalue, "rank_biserial_effect": effect_size,
        "paired_difference_sd_ms": sd, "diagnostic_mean_mde_ms": mde,
        "abs_median_below_diagnostic_mde": abs(median_ms) < mde if mde is not None else None,
        "median_ci_inside_diagnostic_mde": -mde < ci[0] <= ci[1] < mde if mde is not None else None,
    }


def build_report(inputs):
    source = source_digest()
    runner = sha256(Path(__file__).with_name("run_cloud_campaign.py"))
    records, rows = {}, []
    binaries = {}
    deployments = {}
    campaigns = set()
    for p, pairs in inputs.items():
        for client_path, server_path in pairs:
            client_bytes, server_bytes = client_path.read_bytes(), server_path.read_bytes()
            client, server = json.loads(client_bytes), json.loads(server_bytes)
            hashes = validate_rerun(client, server, p, source, runner)
            route, campaign = client["route"], client["campaign_id"]
            cell = (route, p)
            if cell in records or campaign in campaigns:
                raise ValueError("duplicate route/profile or reused campaign ID")
            if route in binaries and hashes != binaries[route]:
                raise ValueError(f"{route}: binary hashes differ between profiles")
            binaries[route] = hashes
            context = deployment_context(client, server)
            if route in deployments and context != deployments[route]:
                raise ValueError(f"{route}: VM, CURVE identity or runtime differs between H2 profiles")
            deployments[route] = context
            campaigns.add(campaign)
            records[cell] = {
                "campaign_id": campaign, "route": route, "concurrent_pairs": p,
                "binary_sha256": hashes,
                "client_json_sha256": hashlib.sha256(client_bytes).hexdigest(),
                "server_json_sha256": hashlib.sha256(server_bytes).hexdigest(),
            }
            rows.extend(analyze_cell(client["samples"], campaign, route, n, p) for n in SPECS[p][0])
    if set(records) != {(route, p) for route in EXPECTED_AWS_REGIONS for p in SPECS}:
        raise ValueError("both targeted profiles on both AWS routes are required")
    apply_holm_families(rows)
    return {
        "schema": "oasis-targeted-h2-rerun-v1",
        "protocol_source_sha256": source, "campaign_runner_sha256": runner,
        "pedersen_generator_sec1_uncompressed_hex": PEDERSEN_RFC9380_SEC1,
        "deployment_context_by_route": deployments,
        "inputs": list(records.values()), "cells": rows,
        "scope": "H2 only: Holm across eight one-pair and four p=1024 cells, in separate families.",
        "effect_direction": "Positive differences and reductions favor BJP.",
        "mde_scope": (
            "Paired-mean normal approximation at nominal two-sided alpha=.05 and power=.80, "
            "using observed dispersion. It is not a prospective margin, Holm-adjusted power, "
            "or evidence of equivalence, even if the median interval lies inside this range."
        ),
        "interval_scope": "Unadjusted paired-bootstrap intervals within each campaign.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary", type=Path, nargs=2, action="append", required=True,
                        metavar=("CLIENT", "SERVER"))
    parser.add_argument("--load-1024", type=Path, nargs=2, action="append", required=True,
                        metavar=("CLIENT", "SERVER"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.out.exists() or args.out.is_symlink():
            raise ValueError("output already exists")
        report = build_report({1: args.primary, 1024: args.load_1024})
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as dest:
            json.dump(report, dest, indent=2)
            dest.write("\n")
    except (OSError, TypeError, KeyError, ValueError) as error:
        parser.exit(1, f"H2 analysis failed: {error}\n")
    print(f"wrote={args.out} cells={len(report['cells'])}")


if __name__ == "__main__":
    main()
