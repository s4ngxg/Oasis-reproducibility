#!/usr/bin/env python3
"""Bind a network-profile result to endpoint-specific qdisc evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

from run_cloud_campaign import SAFE_IDENTIFIER, SUPPORTED_MODES, make_stages, stage_schedule_digest


PROFILES = ("loss5", "burst5", "delay20", "jitter20", "reorder10")
ROUTES = ("eu_to_us", "sg_to_us", "loopback")
ROOT = Path(__file__).resolve().parents[1]
NETEM_COUNTERS = ("bytes", "packets", "drops")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate tc JSON field: {key}")
        result[key] = value
    return result


def validate_tc_snapshot(lines: list[str], profile: str, direction: str,
                         port: int, *, require_counters: bool = False) -> dict:
    """Validate kernel-observed configuration, not the launcher's labels."""
    decoder = json.JSONDecoder(object_pairs_hook=unique_object)
    remaining = "\n".join(lines).strip()
    try:
        qdiscs, end = decoder.raw_decode(remaining)
        remaining = remaining[end:].lstrip()
        filters, end = decoder.raw_decode(remaining)
    except (json.JSONDecodeError, TypeError) as error:
        raise ValueError("tc evidence requires qdisc and filter JSON arrays") from error
    if remaining[end:].strip():
        raise ValueError("unexpected trailing tc evidence")
    if (not isinstance(qdiscs, list) or len(qdiscs) != 2 or
            not all(isinstance(q, dict) for q in qdiscs)):
        raise ValueError("tc evidence requires exactly the prio and netem qdiscs")
    roots = [q for q in qdiscs if q.get("root") is True]
    leaves = [q for q in qdiscs if q.get("kind") == "netem"]
    if (len(roots) != 1 or roots[0].get("kind") != "prio" or
            roots[0].get("handle") != "1:" or len(leaves) != 1 or
            leaves[0].get("handle") != "30:" or leaves[0].get("parent") != "1:3" or
            leaves[0].get("root", False) is not False):
        raise ValueError("tc qdisc hierarchy mismatch")
    root_options = roots[0].get("options", {})
    if (not isinstance(root_options, dict) or root_options.get("bands") != 3 or
            root_options.get("priomap") != [0] * 16):
        raise ValueError("tc default traffic must use the unshaped band")
    options = leaves[0].get("options")
    if not isinstance(options, dict):
        raise ValueError("missing netem options")
    expected = {"limit": 1000, "ecn": False,
                "gap": 1 if profile == "reorder10" else 0}
    if profile in {"loss5", "burst5"}:
        expected["loss-random"] = {
            "loss": 0.05, "correlation": 0.25 if profile == "burst5" else 0.0}
    else:
        expected["delay"] = {
            "delay": 0.02, "jitter": 0.0 if profile == "delay20" else 0.01,
            "correlation": 0.0}
        if profile == "reorder10":
            expected["reorder"] = {"reorder": 0.1, "correlation": 0.5}

    def matches(actual, wanted):
        if isinstance(wanted, dict):
            return (isinstance(actual, dict) and actual.keys() == wanted.keys()
                    and all(matches(actual[k], v) for k, v in wanted.items()))
        if isinstance(wanted, bool):
            return actual is wanted
        return (type(actual) in {int, float} and math.isfinite(actual)
                and math.isclose(actual, wanted, rel_tol=0, abs_tol=1e-6))

    # Newer iproute2 dumps the kernel's PRNG seed alongside the impairment.
    parameters = {key: value for key, value in options.items() if key != "seed"}
    if "seed" in options and (type(options["seed"]) is not int
                              or not 0 <= options["seed"] < 2**64):
        raise ValueError("invalid netem PRNG seed")
    if not matches(parameters, expected):
        raise ValueError(f"observed netem parameters do not match {profile}")
    if (not isinstance(filters, list) or not filters or
            not all(isinstance(f, dict) for f in filters)):
        raise ValueError("missing tc service-port filter")
    rules = []
    for rule in filters:
        if (rule.get("kind") != "flower" or rule.get("protocol") != "ip" or
                rule.get("pref") != 3 or rule.get("chain") != 0):
            raise ValueError("unexpected tc filter or priority")
        if "options" in rule:
            rules.append(rule["options"])
    if len(rules) != 1 or not isinstance(rules[0], dict):
        raise ValueError("exactly one service-port filter rule is required")
    rule = rules[0]
    expected_keys = {"eth_type": "ipv4", "ip_proto": "tcp",
                     f"{direction}_port": port}
    if (rule.get("classid") != "1:3" or rule.get("keys") != expected_keys or
            rule.get("skip_hw") is not True or
            set(rule) - {"handle", "classid", "keys", "skip_hw", "not_in_hw"}):
        raise ValueError("tc filter TCP/port/direction/flow target mismatch")
    snapshot = {"netem": options, "filter_keys": expected_keys, "classid": "1:3"}
    if require_counters:
        counters = {key: leaves[0].get(key) for key in NETEM_COUNTERS}
        if any(type(value) is not int or value < 0 for value in counters.values()):
            raise ValueError("tc evidence requires nonnegative netem packet, byte and drop counters")
        snapshot["netem_counters"] = counters
    return snapshot


def netem_counter_delta(observations: dict | None) -> dict | None:
    if observations is None or "netem_counters" not in observations["apply"]:
        return None
    before = observations["apply"]["netem_counters"]
    after = observations["observe"]["netem_counters"]
    delta = {key: after[key] - before[key] for key in NETEM_COUNTERS}
    if any(value < 0 for value in delta.values()):
        raise ValueError("netem counters decreased between apply and observe")
    return delta


def validate_outcomes(payload: dict) -> list:
    """Recover the whole schedule, then validate the observed prefix and verdicts."""
    if payload.get("schema") != "oasis-stage-outcomes-v2":
        raise ValueError("expected v2 stage outcomes")
    plan = payload.get("measurement_plan", {})
    n, p, modes = (plan.get(key) for key in ("participants", "concurrent_pairs", "modes"))
    trials, warmup = plan.get("trials"), plan.get("warmup")
    campaign, route = payload.get("campaign_id"), payload.get("route")
    role = payload.get("role")
    if (not isinstance(campaign, str) or not SAFE_IDENTIFIER.fullmatch(campaign)
            or route not in ROUTES or role not in ("client", "server")
            or not isinstance(n, list) or not n
            or any(type(x) is not int or not 3 <= x <= 2048 for x in n)
            or not isinstance(p, list) or not p
            or any(type(x) is not int or not 1 <= x <= 4096 for x in p)
            or not isinstance(modes, list) or not modes or any(x not in SUPPORTED_MODES for x in modes)
            or len(n) != len(set(n)) or len(p) != len(set(p)) or len(modes) != len(set(modes))
            or type(trials) is not int or trials < 1 or type(warmup) is not int or warmup < 0
            or len(n) * len(p) * len(modes) * (trials + warmup) > 100_000):
        raise ValueError("invalid fixed-load outcome plan")
    planned = make_stages(campaign, n, p, modes, trials, warmup)
    recorded = payload.get("stages")
    if (payload.get("planned_stages") != len(planned)
            or payload.get("schedule_sha256") != stage_schedule_digest(campaign, route, planned)
            or not isinstance(recorded, list) or not 0 < len(recorded) <= len(planned)):
        raise ValueError("stage outcomes do not match the planned schedule")
    for position, (row, stage) in enumerate(zip(recorded, planned)):
        if (row["schedule_position"], row["participants"], row["items_per_arc"],
                row["planned_pairs"], row["mode"], row["trial"], row["warmup"]) != (
                position, stage.participants, stage.items, stage.concurrent_pairs,
                stage.mode, stage.trial, stage.warmup):
            raise ValueError("recorded outcomes are not a prefix of the plan")
        status = row["status"]
        if status != "completed" and (status != "aborted" or position != len(recorded) - 1):
            raise ValueError("invalid outcome stage status")
        counts = [row.get(key) for key in (
            "attempted_pairs", "completed_pairs", "failed_pairs", "unconfirmed_pairs")]
        if role == "server" and status == "aborted" and counts == [None] * 4:
            continue
        if any(type(value) is not int or value < 0 for value in counts):
            raise ValueError("invalid stage pair counts")
        attempted, completed, failed, unconfirmed = counts
        if attempted > stage.concurrent_pairs or attempted != completed + failed + unconfirmed:
            raise ValueError("pair counts do not reconcile")
        if status == "completed" and completed != stage.concurrent_pairs:
            raise ValueError("completed stage does not cover every pair")
        if role == "client":
            latency = row.get("completed_pair_latencies")
            if (not isinstance(latency, list) or len(latency) != completed
                    or any(type(value["pair_id"]) is not int or not 0 <= value["pair_id"] < attempted
                           or type(value["wall_ns"]) is not int or value["wall_ns"] <= 0
                           for value in latency)
                    or len({value["pair_id"] for value in latency}) != len(latency)):
                raise ValueError("latencies do not match verified pair counts")
    return planned


def build_manifest(result_path: Path | None, *, role: str, route: str,
                   campaign_id: str, profile: str, endpoint: str,
                   service_port: int, tc_path: Path | None = None,
                   outcome_path: Path | None = None, exit_code: int = 0) -> dict:
    if role not in {"client", "server"} or route not in ROUTES:
        raise ValueError("unsupported endpoint role/route")
    if profile not in PROFILES or endpoint not in {"client", "server", "both"}:
        raise ValueError("unsupported network profile/endpoint")
    if type(service_port) is not int or not 1024 <= service_port <= 65535:
        raise ValueError("invalid service port")
    identity = {"role": role, "route": route, "campaign_id": campaign_id}
    if type(exit_code) is not int or not 0 <= exit_code <= 255 or (exit_code and outcome_path is None):
        raise ValueError("invalid campaign exit status")
    payload = (json.loads(result_path.read_text(encoding="utf-8"))
               if result_path is not None and result_path.exists() else None)
    if payload is not None:
        if not isinstance(payload, dict) or payload.get("schema") != "oasis-preswap-cloud-v8":
            raise ValueError("expected native cloud result")
        for field, expected in identity.items():
            if payload.get(field) != expected:
                raise ValueError(f"network result {field} mismatch")
        runtime = payload.get("runtime", {})
        if runtime.get("service_port") != service_port or runtime.get("profiling_mode") != "timing":
            raise ValueError("network result port/profile mismatch")
        if (payload.get("authenticated_transport") is not True or
                payload.get("transport_security", {}).get("mechanism") != "ZeroMQ CURVE"):
            raise ValueError("network result is not CURVE authenticated")
        if not isinstance(payload.get("samples"), list) or not payload["samples"]:
            raise ValueError("network result has no measured samples")
    elif not exit_code:
        raise ValueError("successful run requires native timing results")
    source = payload["environment"].get("protocol_source_sha256") if payload else None
    runner = payload["provenance"].get("runner_sha256") if payload else None
    sample_count = len(payload["samples"]) if payload else 0
    extension = {}
    if outcome_path is not None:
        outcomes = json.loads(outcome_path.read_text(encoding="utf-8"))
        planned = validate_outcomes(outcomes)
        if (any(outcomes[key] != value for key, value in identity.items())
                or outcomes["service_port"] != service_port or outcomes["profiling_mode"] != "timing"):
            raise ValueError("stage outcome identity or runtime differs")
        fully_observed = (len(outcomes["stages"]) == len(planned)
                          and all(row["status"] == "completed" for row in outcomes["stages"]))
        if not exit_code and not fully_observed:
            raise ValueError("successful run has missing or aborted stages")
        complete = [row["schedule_position"] for row in outcomes["stages"]
                    if row["status"] == "completed" and not row["warmup"]]
        actual = [row["schedule_position"] for row in payload["samples"]] if payload else []
        if complete != actual:
            raise ValueError("stage outcomes and timing samples disagree")
        if role == "client" and payload:
            observed = {row["schedule_position"]: row for row in outcomes["stages"]}
            for sample in payload["samples"]:
                latencies = [{"pair_id": row["pair_id"], "wall_ns": row["wall_ns"]}
                             for row in sorted(sample["arcs"], key=lambda row: row["pair_id"])]
                if observed[sample["schedule_position"]]["completed_pair_latencies"] != latencies:
                    raise ValueError("stage outcome latencies and timing samples disagree")
        if payload and (outcomes["protocol_source_sha256"] != source
                        or outcomes["campaign_runner_sha256"] != runner
                        or outcomes["binary_sha256"] != payload["environment"].get("binary_sha256")
                        or outcomes["schedule_sha256"] != payload["experiment_identity"]["schedule_sha256"]):
            raise ValueError("stage outcomes and timing provenance differ")
        source, runner = outcomes["protocol_source_sha256"], outcomes["campaign_runner_sha256"]
        binary = outcomes["binary_sha256"]
        if not isinstance(binary, str) or len(binary) != 64 or any(c not in "0123456789abcdef" for c in binary):
            raise ValueError("stage outcomes lack binary SHA-256")
        extension = {
            "campaign_exit_code": exit_code, "planned_stages": len(planned),
            "recorded_stages": len(outcomes["stages"]),
            "schedule_sha256": outcomes["schedule_sha256"], "native_binary_sha256": binary,
            "outcomes_file": outcome_path.name, "outcomes_sha256": sha256(outcome_path),
        }
    for digest in (source, runner):
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("network result lacks SHA-256 provenance")
    applied = role == endpoint or endpoint == "both"
    filter_direction = "dst" if role == "client" else "src"
    device = None
    observations = None
    if applied:
        if tc_path is None:
            raise ValueError("applied profile requires local tc evidence")
        markers = {}
        segments = {}
        action = None
        for line in tc_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("oasis_netem_profile="):
                fields = unique_object(token.split("=", 1) for token in line.split())
                action = fields.pop("oasis_netem_profile")
                if action not in {"apply", "observe"} or action in markers:
                    raise ValueError("invalid/duplicate tc evidence action")
                markers[action] = fields
                segments[action] = []
            elif action is not None:
                segments[action].append(line)
        if list(markers) != ["apply", "observe"] or markers["apply"] != markers["observe"]:
            raise ValueError("tc evidence requires matching apply and post-run observations")
        expected = {"profile": profile, "direction": "egress", "filter": filter_direction,
                    "service_port": str(service_port)}
        fmt = markers["apply"].get("tc_format")
        if (fmt not in {"json-v1", "json-v2"}
                or any(markers["apply"].get(key) != value for key, value in expected.items())):
            raise ValueError("tc evidence port/profile/direction mismatch")
        device = markers["apply"].get("device")
        if not device:
            raise ValueError("tc evidence lacks device")
        observations = {
            action: validate_tc_snapshot(lines, profile, filter_direction, service_port,
                                         require_counters=fmt == "json-v2")
            for action, lines in segments.items()
        }
        if observations["apply"]["netem"].get("seed") != observations["observe"]["netem"].get("seed"):
            raise ValueError("netem PRNG seed changed between apply and observe")
        counters = netem_counter_delta(observations)
        if counters is not None and sample_count and not counters["packets"]:
            raise ValueError("successful timing samples without any transmitted netem packets")
    elif tc_path is not None:
        raise ValueError("unshaped endpoint must not claim local applied tc evidence")
    return {
        "schema": f"oasis-native-network-profile-v{2 if extension else 1}",
        "campaign_id": campaign_id, "route": route, "role": role,
        "profile": profile, "profile_endpoint": endpoint,
        "local_profile_applied": applied,
        "applied_direction": "egress" if applied else None,
        "filter_direction": filter_direction if applied else None,
        "service_port": service_port, "device": device,
        "result_file": result_path.name if payload else None,
        "result_sha256": sha256(result_path) if payload else None,
        "protocol_source_sha256": source, "campaign_runner_sha256": runner,
        "tc_evidence_file": tc_path.name if tc_path else None,
        "tc_evidence_sha256": sha256(tc_path) if tc_path else None,
        "tc_observations": observations,
        "tc_validation_scope": (
            "Kernel-reported netem parameters, hierarchy and exact TCP port filter "
            "at apply/observe; not continuous attestation. tc does not expose the "
            "delay-distribution table, so its normal distribution is requested by "
            "the hashed launcher, not independently verified by these snapshots."
        ),
        "netem_runner_sha256": sha256(ROOT / "scripts/cloud_netem_profile.sh"),
        "network_role_runner_sha256": sha256(ROOT / "scripts/run_native_network_profile_role.sh"),
        "manifest_writer_sha256": sha256(Path(__file__)),
        "sample_count": sample_count,
        "failure_rate_policy": "report retry/fallback counters; never hide failed sessions",
        **extension,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--route", required=True)
    parser.add_argument("--campaign-id", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--profile-endpoint", required=True)
    parser.add_argument("--service-port", type=int, required=True)
    parser.add_argument("--tc-evidence", type=Path)
    parser.add_argument("--outcomes", type=Path)
    parser.add_argument("--campaign-exit-code", type=int, default=0)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest = build_manifest(args.result, role=args.role, route=args.route,
                              campaign_id=args.campaign_id, profile=args.profile,
                              endpoint=args.profile_endpoint, service_port=args.service_port,
                              tc_path=args.tc_evidence, outcome_path=args.outcomes,
                              exit_code=args.campaign_exit_code)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
