#!/usr/bin/env python3
"""Join per-configuration captures to one-pair trials and test the RTT prediction."""

from __future__ import annotations

import argparse
import bisect
import json
import math
import random
import re
import statistics
import subprocess
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from analyze_cloud_results import BOOTSTRAP_ROUNDS, bootstrap_seed, percentile, validate_timing_pair
from analyze_native_pcap import sha256
from write_native_pcap_manifest import SCHEMA as CAPTURE_SCHEMA


ITEM_COUNTS = (9, 11, 13, 15)
MODES = {
    "reference": "reference-itemwise",
    "coalesced": "phase-coalesced-batch-verification",
    "bjp": "batch-joint-presigning-batch-verification",
}
ROUTES = ("eu_to_us", "sg_to_us")
ROLES = ("client", "server")
WAN_TRIALS = (20, 5)
ENDPOINT_MATCH_FIELDS = (
    "hostname", "host_product_uuid", "instance_type_or_product",
    "kernel", "cpu_count", "network_interface",
    "socket_rmem_max", "socket_wmem_max", "tcp_rmem", "tcp_wmem",
)
FIELDS = (
    "frame.number", "frame.time_epoch", "tcp.stream", "tcp.srcport", "tcp.dstport",
    "tcp.len", "tcp.flags.syn", "tcp.flags.ack", "tcp.analysis.acks_frame",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
)


@dataclass(frozen=True)
class Packet:
    number: int
    seconds: float
    sender: str
    payload: int
    syn: bool
    ack: bool
    acks_frame: int
    retransmitted: bool


def field_is_set(value: str) -> bool:
    return value not in ("", "0")


def parse_packets(rows: str, port: int) -> dict[int, list[Packet]]:
    streams: dict[int, list[Packet]] = defaultdict(list)
    for line in rows.splitlines():
        number, seconds, stream, src, dst, length, syn, ack, ack_of, *retx = line.split("\t")
        if len(retx) != 3 or (int(src) == port) == (int(dst) == port):
            raise ValueError(f"unexpected TCP endpoints in frame {number}")
        timestamp = float(seconds)
        if not math.isfinite(timestamp) or timestamp <= 0:
            raise ValueError(f"invalid timestamp in frame {number}")
        streams[int(stream)].append(Packet(
            int(number), timestamp, "server" if int(src) == port else "client",
            int(length), field_is_set(syn), field_is_set(ack), int(ack_of or 0),
            any(field_is_set(value) for value in retx),
        ))
    return streams


def timestamp(value: str) -> float:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("stage timestamp must specify its time zone")
    return parsed.timestamp()


def trial_streams(samples: list[dict], streams: dict[int, list[Packet]]) -> dict:
    windows = sorted(
        (timestamp(row["stage_started_utc"]), timestamp(row["stage_finished_utc"]),
         row["trial"]) for row in samples
    )
    starts = [start for start, _, _ in windows]
    if any(start >= end or (i and windows[i - 1][1] > start)
           for i, (start, end, _) in enumerate(windows)):
        raise ValueError("invalid or overlapping local stage windows")
    result = {}
    for stream, packets in streams.items():
        syn = next((packet for packet in packets
                    if packet.sender == "client" and packet.syn and not packet.ack), None)
        if syn is None:
            if any(start <= packets[0].seconds < end for start, end, _ in windows):
                raise ValueError(f"TCP stream {stream} starts inside a trial without a SYN")
            continue
        i = bisect.bisect_right(starts, syn.seconds) - 1
        if i < 0 or syn.seconds >= windows[i][1]:
            continue
        trial = windows[i][2]
        if trial in result:
            raise ValueError(f"trial {trial} contains multiple TCP streams")
        result[trial] = (stream, packets, syn)
    if missing := sorted(set(row["trial"] for row in samples) - result.keys()):
        raise ValueError(f"missing TCP connection for trial(s) {missing}")
    return result


def client_rtt_ms(packets: list[Packet], syn: Packet) -> float:
    syn_ack = next((packet for packet in packets if packet.sender == "server"
                    and packet.syn and packet.ack and packet.seconds > syn.seconds), None)
    if syn_ack is None:
        raise ValueError("client capture is missing SYN-ACK")
    if any(packet is not syn and packet.sender == "client" and packet.syn
           and packet.seconds < syn_ack.seconds for packet in packets):
        raise ValueError("client SYN retransmitted before the SYN-ACK; RTT is ambiguous")
    return (syn_ack.seconds - syn.seconds) * 1000


def outgoing_pauses(packets: list[Packet], role: str, rtt_ms: float) -> Iterator[dict]:
    by_number = {packet.number: packet for packet in packets}
    previous = None
    acknowledgments = []
    for packet in packets:
        if packet.payload == 0:
            if previous is not None and packet.sender != role and packet.acks_frame:
                target = by_number.get(packet.acks_frame)
                if target and target.sender == role and target.payload > 0:
                    acknowledgments.append(packet)
            continue
        if packet.sender == role and previous is not None:
            gap_ms = (packet.seconds - previous.seconds) * 1000
            if acknowledgments and 0.5 * rtt_ms <= gap_ms <= 1.5 * rtt_ms:
                yield {
                    "before_frame": previous.number,
                    "after_frame": packet.number,
                    "ack_frame": acknowledgments[-1].number,
                    "acked_payload_frame": acknowledgments[-1].acks_frame,
                    "gap_ms": gap_ms,
                }
        previous = packet if packet.sender == role else None
        acknowledgments.clear()


def read_capture(path: Path, timing: Path, data: dict) -> tuple[dict, dict]:
    port = data["runtime"]["service_port"]
    manifest_path = path.with_suffix(".capture.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for key in ("campaign_id", "role", "route"):
        if manifest[key] != data[key]:
            raise ValueError(f"{path}: manifest {key} does not match timing")
    if (manifest["schema"], manifest["service_port"], manifest["pcap_sha256"],
            manifest["timing_json_sha256"]) != (
            CAPTURE_SCHEMA, port, sha256(path), sha256(timing)):
        raise ValueError(f"{path}: manifest does not match capture or timing inputs")
    if manifest["packet_counts"]["dropped"] != 0:
        raise ValueError(f"{path}: tcpdump did not capture without kernel drops")
    command = ["tshark", "-n", "-o", "tcp.analyze_sequence_numbers:TRUE",
               "-r", str(path), "-Y", "tcp",
               "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for field in FIELDS:
        command.extend(("-e", field))
    output = subprocess.run(command, check=True, capture_output=True, text=True)
    streams = parse_packets(output.stdout, port)
    if sum(map(len, streams.values())) != manifest["packet_counts"]["captured"]:
        raise ValueError(f"{path}: tshark TCP row count does not match capture count")
    return streams, {**manifest, "capture_manifest_sha256": sha256(manifest_path)}


def trace_trials(role_samples: dict, role_streams: dict) -> list[dict]:
    by_role = {role: trial_streams(role_samples[role], role_streams[role]) for role in ROLES}
    result = []
    for sample in sorted(role_samples["client"], key=lambda row: row["trial"]):
        trial = sample["trial"]
        _, client_packets, syn = by_role["client"][trial]
        rtt_ms = client_rtt_ms(client_packets, syn)
        captures = {}
        for role in ROLES:
            stream, packets, _ = by_role[role][trial]
            if {packet.sender for packet in packets if packet.payload > 0} != set(ROLES):
                raise ValueError(f"{role} trial {trial} lacks bilateral TCP payloads")
            captures[role] = {
                "tcp_stream": stream,
                "payload_packets": sum(packet.payload > 0 for packet in packets),
                "retransmission_packets": sum(packet.retransmitted for packet in packets),
                "outgoing_ack_gaps": list(outgoing_pauses(packets, role, rtt_ms)),
            }
        result.append({
            "trial": trial,
            "latency_ms": sample["critical_arc_wall_ns"] / 1e6,
            "syn_ack_rtt_ms": rtt_ms,
            "captures": captures,
        })
    return result


def validate_cell_workload(client: dict, campaign: str, route: str, count: int, config: str) -> None:
    if (client["campaign_id"], client["route"], client["participants"],
            client["concurrent_pair_values"], client["modes"]) != (
            campaign, route, [(count + 1) // 2], [1], [MODES[config]]):
        raise ValueError(f"{campaign}: timing workload or campaign identity mismatch")
    if route in ROUTES and (client["trials"], client["warmup"]) != WAN_TRIALS:
        raise ValueError(f"{campaign}: WAN cell requires 20 measured trials and 5 warm-ups")


def match_context(client: dict, server: dict, captures: dict) -> dict:
    return {
        "trial_schedule": [client["trials"], client["warmup"]],
        "runtime": client["runtime"],
        "transport_security": client["transport_security"],
        "endpoint_environment": {
            row["role"]: {key: row["environment"].get(key) for key in ENDPOINT_MATCH_FIELDS}
            for row in (client, server)
        },
        "capture_interfaces": {role: captures[role]["interface"] for role in ROLES},
    }


def validate_route_cells(route: str, cells: list[dict]) -> None:
    first = cells[0]
    for cell in cells[1:]:
        for field in ("role_binary_hashes", "gateway_binary_sha256", "match_context"):
            if cell[field] != first[field]:
                raise ValueError(f"{route}: {field} differs across cells ({cell['campaign_id']})")


def read_cell(route: str, prefix: str, count: int, config: str,
              timing_dir: Path, pcap_dir: Path) -> dict:
    campaign = f"{prefix}-pcap-k{count}-{config}"
    timing = {role: timing_dir / f"{campaign}-{role}.json" for role in ROLES}
    data = {role: json.loads(path.read_text(encoding="utf-8"))
            for role, path in timing.items()}
    client, server = (data[role] for role in ROLES)
    validate_timing_pair(client, server)
    validate_cell_workload(client, campaign, route, count, config)
    captures, streams = {}, {}
    for role in ROLES:
        streams[role], captures[role] = read_capture(
            pcap_dir / f"{campaign}-{role}.pcap", timing[role], data[role])
    trials = trace_trials({role: data[role]["samples"] for role in ROLES}, streams)
    return {
        "campaign_id": campaign,
        "k": count, "configuration": config, "mode": MODES[config],
        "service_port": client["runtime"]["service_port"],
        "protocol_source_sha256": client["environment"]["protocol_source_sha256"],
        "runner_sha256": client["provenance"]["runner_sha256"],
        "role_binary_hashes": {
            role: data[role]["environment"]["binary_sha256"] for role in ROLES
        },
        "gateway_binary_sha256": server["environment"]["gateway_binary_sha256"],
        "match_context": match_context(client, server, captures),
        "capture_provenance": captures,
        "median_latency_ms": statistics.median(row["latency_ms"] for row in trials),
        "median_syn_ack_rtt_ms": statistics.median(row["syn_ack_rtt_ms"] for row in trials),
        "trial_count": len(trials),
        "trials_with_outgoing_ack_gap": {
            role: sum(bool(row["captures"][role]["outgoing_ack_gaps"]) for row in trials)
            for role in ROLES
        },
        "trials_with_retransmission": sum(
            any(row["captures"][role]["retransmission_packets"] for role in ROLES)
            for row in trials
        ),
        "trials": trials,
    }


def diagnostic_ci(cells: dict, count: int, route: str, rounds: int) -> dict:
    """Resample complete trial rows independently within the six relevant cells."""
    rng = random.Random(bootstrap_seed("pcap-threshold", route, count))
    by_k = {k: {config: cells[k, config]["trials"] for config in MODES} for k in (9, count)}
    reductions = {config: [] for config in MODES}
    excess = {config: [] for config in ("coalesced", "bjp")}
    for _ in range(rounds):
        draws = {k: {mode: rng.choices(rows, k=len(rows)) for mode, rows in modes.items()}
                 for k, modes in by_k.items()}
        denominator = statistics.median(
            trial["syn_ack_rtt_ms"] for rows in draws[9].values() for trial in rows
        )
        changes = {}
        for config in MODES:
            late, early = (statistics.median(trial["latency_ms"] for trial in draws[k][config])
                           for k in (count, 9))
            changes[config] = (late - early) / denominator
            reductions[config].append(changes[config])
        for config in excess:
            excess[config].append(changes["reference"] - changes[config])
    return {
        label: {mode: [percentile(values, 0.025), percentile(values, 0.975)]
                for mode, values in samples.items()}
        for label, samples in (("delta_in_baseline_rtts_ci95", reductions),
                               ("reference_excess_in_baseline_rtts_ci95", excess))
    }


def contrasts(cells: list[dict], route: str, rounds: int = BOOTSTRAP_ROUNDS) -> dict:
    baseline_rtt = statistics.median(
        row["syn_ack_rtt_ms"] for cell in cells if cell["k"] == 9 for row in cell["trials"]
    )
    indexed = {(cell["k"], cell["configuration"]): cell for cell in cells}
    medians = {key: cell["median_latency_ms"] for key, cell in indexed.items()}
    rows = []
    for count in ITEM_COUNTS[1:]:
        delta = {config: medians[count, config] - medians[9, config] for config in MODES}
        rows.append({
            "k": count, "baseline_k": 9, "delta_ms": delta,
            "delta_in_baseline_rtts": {config: value / baseline_rtt for config, value in delta.items()},
            "reference_excess_in_baseline_rtts": {
                control: (delta["reference"] - delta[control]) / baseline_rtt
                for control in ("coalesced", "bjp")
            },
            **diagnostic_ci(indexed, count, route, rounds),
        })
    return {"baseline_syn_ack_rtt_median_ms": baseline_rtt, "versus_k9": rows}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for route in ROUTES:
        parser.add_argument("--" + route.replace("_", "-") + "-prefix")
    parser.add_argument("--loopback-prefix", help="validate a local capture matrix without making a WAN claim")
    parser.add_argument("--timing-dir", type=Path, required=True)
    parser.add_argument("--pcap-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    wan = {route: getattr(args, route + "_prefix") for route in ROUTES}
    if args.loopback_prefix:
        if any(wan.values()):
            parser.error("loopback and AWS capture prefixes cannot be mixed")
        prefixes = {"loopback": args.loopback_prefix}
    else:
        if not all(wan.values()):
            parser.error("supply both AWS route prefixes or one loopback prefix")
        prefixes = wan
    if args.out.exists() or args.out.is_symlink():
        parser.error(f"output already exists: {args.out}")
    all_cells = {}
    try:
        tshark_version = subprocess.check_output(["tshark", "--version"], text=True).splitlines()[0]
        for route, prefix in prefixes.items():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", prefix):
                raise ValueError(f"invalid campaign prefix: {prefix}")
            all_cells[route] = [
                read_cell(route, prefix, k, mode, args.timing_dir, args.pcap_dir)
                for k in ITEM_COUNTS for mode in MODES
            ]
            validate_route_cells(route, all_cells[route])
        if len({(cell["protocol_source_sha256"], cell["runner_sha256"])
                for cells in all_cells.values() for cell in cells}) != 1:
            raise ValueError("protocol source or timing runner hashes differ across cells")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"threshold analysis failed: {error}\n")
    report = {
        "schema": "oasis-pcap-threshold-study-v1",
        "tshark_version": tshark_version,
        "analysis_script_sha256": sha256(Path(__file__)),
        "measurement_scope": "loopback-wiring-only" if args.loopback_prefix else "aws-wan",
        "prediction": (None if args.loopback_prefix
                       else "reference rises about 2 RTT at k=11; coalesced and BJP do not"),
        "timing_scope": (
            "Differences of per-cell medians, not paired trials across captures. "
            "Bootstrap intervals resample trials independently within each cell and "
            "are diagnostic of within-cell variability, not between-deployment uncertainty."
        ),
        "bootstrap_rounds": BOOTSTRAP_ROUNDS,
        "packet_scope": (
            "Candidate stalls only: same-direction payload gaps of 0.5-1.5 client "
            "handshake RTT, with an intervening ACK of observed outgoing data. "
            "CURVE payloads are not decoded; handshake, scheduling, offload and "
            "retransmissions can affect observations. This does not measure cwnd."
        ),
        "study": {route: {**({} if args.loopback_prefix else contrasts(cells, route)), "cells": cells}
                  for route, cells in all_cells.items()},
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
