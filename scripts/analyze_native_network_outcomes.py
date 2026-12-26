#!/usr/bin/env python3
"""Account for completed, failed and unobserved pairs in a shaped native run."""

from __future__ import annotations

import argparse
import json
import statistics
from collections import defaultdict
from pathlib import Path

from analyze_cloud_results import validate_role
from write_native_network_manifest import build_manifest, netem_counter_delta, sha256, validate_outcomes


def evidence_path(root: Path, name: str | None) -> Path | None:
    if name is None:
        return None
    if not isinstance(name, str) or name in ("", ".", "..") or Path(name).name != name:
        raise ValueError("manifest entries must be sibling files")
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing or indirect evidence file: {path}")
    return path


def read_role(path: Path, role: str) -> tuple[dict, dict]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "oasis-native-network-profile-v2" or manifest.get("role") != role:
        raise ValueError(f"expected v2 network manifest for {role}")
    files = {}
    for key in ("outcomes", "result", "tc_evidence"):
        asset = evidence_path(path.parent, manifest.get(f"{key}_file"))
        if (sha256(asset) if asset else None) != manifest.get(f"{key}_sha256"):
            raise ValueError(f"{role} {key} SHA-256 mismatch")
        files[key] = asset
    if files["outcomes"] is None:
        raise ValueError(f"{role} manifest lacks outcome evidence")
    checked = build_manifest(
        files["result"], role=role, route=manifest["route"], campaign_id=manifest["campaign_id"],
        profile=manifest["profile"], endpoint=manifest["profile_endpoint"],
        service_port=manifest["service_port"], tc_path=files["tc_evidence"],
        outcome_path=files["outcomes"], exit_code=manifest["campaign_exit_code"],
    )
    for field in (
        "local_profile_applied", "protocol_source_sha256", "campaign_runner_sha256",
        "schedule_sha256", "native_binary_sha256", "planned_stages",
        "recorded_stages", "sample_count", "tc_observations",
    ):
        if checked[field] != manifest[field]:
            raise ValueError(f"{role} manifest {field} does not match its evidence")
    return manifest, json.loads(files["outcomes"].read_text(encoding="utf-8"))


def summarize(client_path: Path, server_path: Path, *, require_match_context: bool = False) -> dict:
    client, evidence = read_role(client_path, "client")
    server, server_evidence = read_role(server_path, "server")
    for field in ("campaign_id", "route", "profile", "profile_endpoint", "service_port",
                  "protocol_source_sha256", "campaign_runner_sha256", "schedule_sha256"):
        if client[field] != server[field]:
            raise ValueError(f"client/server {field} differs")
    if evidence["measurement_plan"] != server_evidence["measurement_plan"]:
        raise ValueError("client/server measurement plans differ")
    plan = validate_outcomes(evidence)
    by_cell = defaultdict(list)
    for position, stage in enumerate(plan):
        if not stage.warmup:
            by_cell[stage.participants, stage.concurrent_pairs, stage.mode].append(position)
    observed = {row["schedule_position"]: row for row in evidence["stages"]}
    observed_server = {row["schedule_position"]: row for row in server_evidence["stages"]}
    cells = []
    for (n, p, mode), positions in sorted(by_cell.items()):
        c = [observed[i] for i in positions if i in observed]
        s = [observed_server[i] for i in positions if i in observed_server]
        attempted = sum(row["attempted_pairs"] for row in c)
        completed = sum(row["completed_pairs"] for row in c)
        planned = len(positions) * p
        latencies = [value["wall_ns"] for row in c for value in row["completed_pair_latencies"]]
        cells.append({
            "participants": n, "items_per_arc": 2 * n - 1, "concurrent_pairs": p, "mode": mode,
            "planned_trials": len(positions), "client_observed_trials": len(c),
            "server_observed_trials": len(s),
            "client_aborted_trials": sum(row["status"] == "aborted" for row in c),
            "server_aborted_trials": sum(row["status"] == "aborted" for row in s),
            "planned_pairs": planned, "launched_pairs": attempted, "verified_pairs": completed,
            "observed_nonzero_exit_pairs": sum(row["failed_pairs"] for row in c),
            "launched_without_verdict_pairs": sum(row["unconfirmed_pairs"] for row in c),
            "not_launched_or_not_recorded_pairs": planned - attempted,
            "verified_fraction_of_launched": completed / attempted if attempted else None,
            "median_verified_latency_ms": statistics.median(latencies) / 1e6 if latencies else None,
            "host_retransmission_deltas": {
                role: [row.get("tcp_retransmitted_segments") for row in rows]
                for role, rows in (("client", c), ("server", s))
            },
            "server_completion_replay_requests_per_stage": [
                row.get("completion_replay_requests") for row in s
            ],
        })
    result = {
        "schema": "oasis-native-network-outcome-analysis-v1",
        "campaign_id": client["campaign_id"], "route": client["route"],
        "profile": client["profile"], "profile_endpoint": client["profile_endpoint"],
        "campaign_exit_codes": {m["role"]: m["campaign_exit_code"] for m in (client, server)},
        "partial": client["campaign_exit_code"] != 0 or server["campaign_exit_code"] != 0,
        "netem_counter_deltas": {
            m["role"]: netem_counter_delta(m["tc_observations"]) for m in (client, server)
        },
        "provenance": {
            "manifest_sha256": {"client": sha256(client_path), "server": sha256(server_path)},
            "protocol_source_sha256": client["protocol_source_sha256"],
            "schedule_sha256": client["schedule_sha256"],
        },
        "interpretation": (
            "Measured stages only. Latency is conditional on verified completion; a run that "
            "stopped at its first error cannot estimate completion for untouched cells. "
            "TCP retransmissions are endpoint-wide counter deltas, not flow-specific observations. "
            "Netem deltas span all matched traffic, including warm-ups; drops are not per-flow loss estimates. "
            "Null means the endpoint was unshaped or its older snapshots did not record counters."
        ),
        "cells": cells,
    }
    if require_match_context:
        timing_context = {}
        for manifest, path in ((client, client_path), (server, server_path)):
            role = manifest["role"]
            timing_file = evidence_path(path.parent, manifest["result_file"])
            if timing_file is None:
                timing_context[role] = None
                continue
            timing = json.loads(timing_file.read_text(encoding="utf-8"))
            validate_role(timing, role)
            environment = timing["environment"]
            timing_context[role] = {
                "runtime": timing["runtime"],
                "transport_security": timing["transport_security"],
                "endpoint": {key: environment.get(key) for key in (
                    "hostname", "host_product_uuid", "kernel", "network_interface",
                    "instance_type_or_product", "placement_validation", "gateway_binary_sha256",
                )},
            }
        result["comparison_context"] = {
            "measurement_plan": evidence["measurement_plan"],
            "campaign_runner_sha256": client["campaign_runner_sha256"],
            "protocol_source_sha256": client["protocol_source_sha256"],
            "service_port": client["service_port"],
            "roles": {
                manifest["role"]: {
                    field: manifest[field] for field in ("native_binary_sha256", "netem_runner_sha256",
                                                        "network_role_runner_sha256", "device")
                } for manifest in (client, server)
            },
        }
        result["available_timing_context"] = timing_context
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", type=Path)
    parser.add_argument("server", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = summarize(args.client, args.server)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    except (OSError, TypeError, KeyError, ValueError) as error:
        parser.exit(1, f"network outcome analysis failed: {error}\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
