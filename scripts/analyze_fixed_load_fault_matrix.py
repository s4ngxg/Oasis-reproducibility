#!/usr/bin/env python3
"""Revalidate and assemble the server-egress fault matrix at p=64."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from analyze_native_network_outcomes import summarize
from run_cloud_campaign import DEFAULT_MODES, EXPECTED_AWS_REGIONS


PROFILES = ("loss5", "burst5", "reorder10")
PARTICIPANTS = [3, 5, 8, 16]
PAIRS = 64


def validate_matrix(campaigns: list[dict], *, loopback: bool = False) -> dict:
    routes = ("loopback",) if loopback else tuple(EXPECTED_AWS_REGIONS)
    expected = {(route, profile) for route in routes for profile in PROFILES}
    by_key, campaign_ids = {}, set()
    route_context = {}
    observed_timing = {}
    plans = []
    for report in campaigns:
        route, profile = report["route"], report["profile"]
        key = (route, profile)
        if key not in expected or report["profile_endpoint"] != "server":
            raise ValueError("unexpected route, profile or non-server-egress evidence")
        if key in by_key or report["campaign_id"] in campaign_ids:
            raise ValueError("duplicate route/profile or reused fixed-load campaign ID")
        context = report["comparison_context"]
        plan = context["measurement_plan"]
        if plan["participants"] != PARTICIPANTS or plan["concurrent_pairs"] != [PAIRS]:
            raise ValueError("fixed-load study requires n=3,5,8,16 at p=64")
        if not loopback and (plan["modes"], plan["trials"], plan["warmup"]) != (list(DEFAULT_MODES), 20, 5):
            raise ValueError("AWS matrix requires all five modes, 20 trials and 5 warm-ups")
        expected_cells = {(n, PAIRS, mode) for n in PARTICIPANTS for mode in plan["modes"]}
        cells = report["cells"]
        if len(cells) != len(expected_cells) or {
            (row["participants"], row["concurrent_pairs"], row["mode"]) for row in cells
        } != expected_cells:
            raise ValueError("fixed-load workload cells are missing or duplicated")
        if context != route_context.setdefault(route, context):
            raise ValueError(f"{route}: plan, source, runner, binaries or capture settings differ across profiles")
        plans.append((plan, context["protocol_source_sha256"], context["campaign_runner_sha256"]))
        for role, timing in report["available_timing_context"].items():
            if timing is not None and timing != observed_timing.setdefault((route, role), timing):
                raise ValueError(f"{route}: {role} host, credentials or runtime differ across profiles")
        by_key[key] = report
        campaign_ids.add(report["campaign_id"])
    if set(by_key) != expected:
        raise ValueError("all three profiles are required on each selected route")
    if any(plan != plans[0] for plan in plans[1:]):
        raise ValueError("measurement plans, source or timing runner differ across routes")

    ordered = [by_key[(route, profile)] for route in routes for profile in PROFILES]
    rows = [
        {"route": report["route"], "profile": report["profile"], "campaign_id": report["campaign_id"], **row}
        for report in ordered for row in report["cells"]
    ]
    coverage = {
        field: sum(row[field] for row in rows)
        for field in ("planned_pairs", "launched_pairs", "verified_pairs", "observed_nonzero_exit_pairs",
                      "launched_without_verdict_pairs", "not_launched_or_not_recorded_pairs")
    }
    return {
        "schema": "oasis-fixed-load-netem-matrix-v1",
        "scope": "loopback-regression-only" if loopback else "aws-server-egress",
        "plan": plans[0][0],
        "profile_count": len(ordered), "cell_count": len(rows),
        "partial_campaigns": [r["campaign_id"] for r in ordered if r["partial"]],
        "profiles_missing_timing_context": [
            r["campaign_id"] for r in ordered if any(v is None for v in r["available_timing_context"].values())
        ],
        "campaigns": ordered, "coverage": coverage,
        "interpretation": (
            "Coverage totals describe observation, not a pooled performance estimate. "
            "Unrun or unconfirmed pairs are never treated as successful. Latencies condition on "
            "client-verified output; host/runtime checks are limited to available timing records."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair", type=Path, nargs=2, action="append", metavar=("CLIENT", "SERVER"), required=True)
    parser.add_argument("--loopback", action="store_true", help="accept the local diagnostic plan only")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists() or args.out.is_symlink():
        parser.error("output already exists")
    try:
        campaigns = [summarize(client, server, require_match_context=True) for client, server in args.pair]
        report = validate_matrix(campaigns, loopback=args.loopback)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2, allow_nan=False)
            output.write("\n")
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"fixed-load analysis failed: {error}\n")
    print(f"wrote={args.out} profiles={report['profile_count']} cells={report['cell_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
