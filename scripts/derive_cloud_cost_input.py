#!/usr/bin/env python3
"""Derive a non-priced cloud-cost input from retained campaign JSON.

This command never invents provider prices or instance-hour quantities.  It
extracts measured/warm-up counts and emits a template that must be completed
from billing or provider pricing evidence before ``build_cloud_cost_report.py``
can produce an official report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from build_cloud_cost_report import integer_value


ROUTE_REGIONS = {
    "eu_to_us": ("eu-central-1", "us-east-1"),
    "sg_to_us": ("ap-southeast-1", "us-east-1"),
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def derive(paths: list[Path]) -> dict[str, object]:
    if not paths:
        raise ValueError("at least one cloud result is required")
    campaigns: dict[tuple[str, str], dict[str, object]] = {}
    campaign_routes: dict[str, str] = {}
    evidence = []
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("schema") != "oasis-preswap-cloud-v8":
            raise ValueError(f"{path}: expected oasis-preswap-cloud-v8")
        campaign = payload.get("campaign_id")
        route = payload.get("route")
        if not isinstance(campaign, str) or not campaign.strip() or route not in ROUTE_REGIONS:
            raise ValueError(f"{path}: missing campaign_id or supported route")
        if campaign in campaign_routes and campaign_routes[campaign] != route:
            raise ValueError(f"{path}: campaign ID reused across routes: {campaign}")
        campaign_routes[campaign] = route
        key = (campaign, route)
        samples = payload.get("samples")
        runtime = payload.get("runtime")
        if not isinstance(samples, list) or not isinstance(runtime, dict):
            raise ValueError(f"{path}: samples/runtime are required")
        measured = len(samples)
        try:
            stage_count = integer_value(runtime["stage_count"], "runtime.stage_count")
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"{path}: invalid runtime.stage_count") from error
        warmups = stage_count - measured
        if measured <= 0 or warmups < 0:
            raise ValueError(f"{path}: invalid measured/stage counts")
        dimensions = [payload.get(field) for field in
                      ("participants", "concurrent_pair_values", "modes")]
        if any(not isinstance(values, list) or not values for values in dimensions):
            raise ValueError(f"{path}: complete campaign matrix dimensions are required")
        trials = integer_value(payload.get("trials"), "trials")
        warmup_trials = integer_value(payload.get("warmup"), "warmup")
        cells = 1
        for values in dimensions:
            if len(values) != len(set(values)):
                raise ValueError(f"{path}: duplicate campaign matrix dimension")
            cells *= len(values)
        if measured != cells * trials or stage_count != cells * (trials + warmup_trials):
            raise ValueError(f"{path}: incomplete campaign or inconsistent matrix counts")
        current = campaigns.get(key)
        if current is not None and (
            current["measured_runs"] != measured or
            current["warmup_runs"] != warmups
        ):
            raise ValueError(f"{path}: endpoint run-count mismatch for {key}")
        roles = set(current.get("roles", ())) if current else set()
        role = str(payload.get("role", ""))
        if role not in {"client", "server"}:
            raise ValueError(f"{path}: role must be client or server")
        if role in roles:
            raise ValueError(f"{path}: duplicate endpoint role for {key}")
        roles.add(role)
        campaigns[key] = {
            "campaign_id": campaign,
            "route": route,
            "measured_runs": measured,
            "warmup_runs": warmups,
            "roles": sorted(roles),
            "failed_runs": None,
            "pilot_runs": None,
            "compute": [
                {
                    "region": ROUTE_REGIONS[route][0],
                    "description": "initiator instance-hours; fill from billing",
                    "quantity": 0,
                    "unit": "instance-hour",
                    "unit_price_usd": 0,
                },
                {
                    "region": ROUTE_REGIONS[route][1],
                    "description": "responder instance-hours; fill from billing",
                    "quantity": 0,
                    "unit": "instance-hour",
                    "unit_price_usd": 0,
                },
            ],
            "storage": [{
                "region": "all",
                "description": "campaign storage; fill from billing",
                "quantity": 0,
                "unit": "GB-month",
                "unit_price_usd": 0,
            }],
            "data_transfer": [{
                "region": f"{ROUTE_REGIONS[route][0]}_to_{ROUTE_REGIONS[route][1]}",
                "description": "cross-region transfer; fill from billing",
                "quantity": 0,
                "unit": "GB",
                "unit_price_usd": 0,
            }],
        }
        evidence.append({
            "path": str(path),
            "sha256": sha256(path),
            "role": payload.get("role"),
            "campaign_id": campaign,
            "route": route,
            "measured_stages": measured,
            "warmup_stages": warmups,
        })
    incomplete = [
        key for key, value in campaigns.items()
        if value.get("roles") != ["client", "server"]
    ]
    if incomplete:
        raise ValueError(f"missing client/server endpoint for campaigns: {incomplete}")
    return {
        "schema": "oasis-cloud-cost-input-v1",
        "template": True,
        "currency": "USD",
        "pricing": {
            "source_url": "https://REPLACE_WITH_PRICING_SOURCE",
            "retrieved_at_utc": "REPLACE_WITH_UTC_TIMESTAMP",
            "notes": "Fill all quantities and unit prices from provider billing evidence before use.",
        },
        "run_count_semantics": (
            "measured_runs is len(samples) and warmup_runs is "
            "runtime.stage_count-len(samples) after complete-matrix validation; "
            "failed_runs/pilot_runs are unknown until reconciled against logs. "
            "Counts are disjoint configuration stages, not pair sessions; include "
            "pilot warm-ups in pilot_runs, not again in warmup_runs."
        ),
        "source_evidence": evidence,
        "campaigns": list(campaigns.values()),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("inputs", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = derive(args.inputs)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output} campaigns={len(output['campaigns'])}")
    print("status=template-requires-billing-quantities-and-prices")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
