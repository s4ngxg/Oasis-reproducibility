#!/usr/bin/env python3
"""Validate original checkpoints and whole-cell comparator reruns without merging raw files."""

import argparse
import json
from collections import defaultdict
from pathlib import Path

import analyze_overlapped_comparator as comp
from analyze_cloud_results import sample_key, validate_role, validate_timing_pair
from run_cloud_campaign import make_stages, stage_schedule_digest


def read_json(path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def inspect_pair(paths, *, allow_prefix=False, dimensions=(comp.PARTICIPANTS, comp.PAIRS)):
    client, server = map(read_json, paths)
    participants, pairs = dimensions
    campaign, route = client["campaign_id"], client["route"]
    source = comp.source_digest()
    runner = comp.sha256(Path(__file__).with_name("run_cloud_campaign.py"))
    stages = make_stages(campaign, list(participants), list(pairs), list(comp.MODES),
                         comp.TRIALS, comp.WARMUP)
    schedule = stage_schedule_digest(campaign, route, stages)
    expected = [(pos, (s.participants, s.concurrent_pairs, s.mode, s.trial))
                for pos, s in enumerate(stages) if not s.warmup]
    for role, data in (("client", client), ("server", server)):
        validate_role(data, role)
        if (data["campaign_id"], data["route"]) != (campaign, route):
            raise ValueError("Role identity mismatch")
        if (data["participants"], data["concurrent_pair_values"], data["modes"],
            data["trials"], data["warmup"]) != (list(participants), list(pairs), list(comp.MODES),
                                               comp.TRIALS, comp.WARMUP):
            raise ValueError("Unexpected comparator plan")
        if (data["randomization"]["schedule_sha256"] != schedule or
                data["runtime"]["stage_count"] != len(stages) or
                data["environment"]["protocol_source_sha256"] != source or
                data["provenance"]["runner_sha256"] != runner):
            raise ValueError("Timing schedule or source provenance differs")
        observed = [(row["schedule_position"], sample_key(row)) for row in data["samples"]]
        if not observed or observed != expected[:len(observed)] or (
                not allow_prefix and observed != expected):
            raise ValueError(f"{role} output is not the required complete schedule or prefix")
    recorded = min(len(data["samples"]) for data in (client, server))
    cells = {(n, p) for n in participants for p in pairs}
    covered = defaultdict(int)
    for _, (n, p, _, _) in expected[:recorded]:
        covered[n, p] += 1
    complete = {cell for cell in cells if covered[cell] == len(comp.MODES) * comp.TRIALS}
    if not complete:
        raise ValueError("No complete cells in the validated prefix")
    by_cell = []
    for data in (client, server):
        groups = defaultdict(list)
        for row in data["samples"]:
            groups[row["participants"], row["concurrent_pairs"]].append(row)
        by_cell.append(groups)
    for n, p in sorted(complete):
        # This view changes only the indexing bounds; raw files and sample identity
        # fields remain unchanged and the original schedules were checked above.
        views = [{**data, "participants": [n], "concurrent_pair_values": [p],
                  "samples": groups[n, p]}
                 for data, groups in zip((client, server), by_cell)]
        validate_timing_pair(*views)
    summary, effects = comp.summarize({**client, "samples": [
        row for cell in sorted(complete) for row in by_cell[0][cell]
    ]}, complete)
    evidence = {
        "campaign_id": campaign, "route": route,
        "completed_cells": sorted(complete), "missing_cells": sorted(cells - complete),
        "recorded_samples": [len(data["samples"]) for data in (client, server)],
        "role_json_sha256": [comp.evidence_sha256(path) for path in paths],
        "endpoint_context": [
            {"binary_sha256": data["environment"]["binary_sha256"],
             "gateway_binary_sha256": data["environment"].get("gateway_binary_sha256"),
             "host_product_uuid": data["environment"].get("host_product_uuid"),
             "hostname": data["environment"]["hostname"],
             "kernel": data["environment"]["kernel"],
             "aws_instance_id": data["environment"]["aws_imds"]["instance_id"],
             "transport_security": data["transport_security"],
             "runtime": {key: value for key, value in data["runtime"].items() if key != "stage_count"}}
            for data in (client, server)
        ],
    }
    return evidence, summary, effects


def build_report(eu, sg_prefix, sg_rerun):
    eu_route, eu_input, rows, effects = comp.analyze_route(
        *eu, comp.source_digest(), comp.sha256(Path(__file__).with_name("run_cloud_campaign.py")))
    prefix, prefix_rows, prefix_effects = inspect_pair(sg_prefix, allow_prefix=True)
    missing = set(prefix["missing_cells"])
    participants = tuple(sorted({n for n, _ in missing}))
    pairs = tuple(sorted({p for _, p in missing}))
    if not missing or missing != {(n, p) for n in participants for p in pairs}:
        raise ValueError("Missing cells do not match a rectangular recovery plan")
    rerun, rerun_rows, rerun_effects = inspect_pair(sg_rerun, dimensions=(participants, pairs))
    if (eu_route != "eu_to_us" or prefix["route"] != "sg_to_us" or rerun["route"] != "sg_to_us"
            or prefix["campaign_id"] == rerun["campaign_id"]
            or set(rerun["completed_cells"]) != missing
            or prefix["endpoint_context"] != rerun["endpoint_context"]):
        raise ValueError("Recovery must fill exactly the missing cells on the same Singapore endpoints")
    rows.extend(prefix_rows + rerun_rows)
    effects.extend(prefix_effects + rerun_effects)
    if len(rows) != 240 or len(effects) != 80:
        raise ValueError("Incomplete comparator matrix")
    for family in ("comparator-one-pair", "comparator-load"):
        comp.holm_adjust_family([row for row in effects if row["holm_family"] == family])
    return {
        "schema": "oasis-overlapped-comparator-aws-recovery-v1",
        "scope": "Component benchmark; Singapore is split by whole cells across two measurement periods.",
        "inference": "Within-cell paired contrasts; no pairing or pooling of trials across campaign IDs. Holm across routes and contrasts within each metric regime.",
        "analysis_sha256": {
            name: comp.sha256(Path(__file__).with_name(name))
            for name in (Path(__file__).name, "analyze_overlapped_comparator.py", "analyze_cloud_results.py")
        },
        "inputs": {"eu_to_us": eu_input, "sg_to_us_original": prefix, "sg_to_us_recovery": rerun},
        "mode_rows": rows, "paired_effects": effects,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sg-prefix", type=Path, nargs=2, required=True)
    parser.add_argument("--eu", type=Path, nargs=2)
    parser.add_argument("--sg-rerun", type=Path, nargs=2)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if bool(args.eu) != bool(args.sg_rerun) or args.out.exists():
        parser.error("provide both complete EU and SG rerun evidence, or neither for a prefix audit")
    if args.eu:
        report = build_report(args.eu, args.sg_prefix, args.sg_rerun)
    else:
        report, _, _ = inspect_pair(args.sg_prefix, allow_prefix=True)
    with args.out.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, allow_nan=False)
        handle.write("\n")


if __name__ == "__main__":
    main()
