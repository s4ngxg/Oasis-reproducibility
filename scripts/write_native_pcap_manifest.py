#!/usr/bin/env python3
"""Bind a finished timing report to the simultaneous tcpdump capture."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from analyze_native_pcap import sha256


SCHEMA = "oasis-native-pcap-capture-v1"


def capture_counts(log: str) -> dict[str, int]:
    counts = {}
    for name, suffix in (("captured", "captured"), ("dropped", "dropped by kernel")):
        matches = re.findall(rf"^(\d+) packets? {suffix}\s*$", log, flags=re.M)
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous tcpdump {name} counter")
        counts[name] = int(matches[0])
    if counts["captured"] == 0:
        raise ValueError("tcpdump captured no packets")
    return counts


def write_manifest(pcap: Path, timing: Path, interface: str, port: int) -> Path:
    path = pcap.with_suffix(".capture.json")
    timing_data = json.loads(timing.read_text(encoding="utf-8"))
    if timing_data["runtime"]["service_port"] != port:
        raise ValueError("capture and timing service ports differ")
    log = pcap.with_suffix(pcap.suffix + ".tcpdump.log")
    manifest = {
        "schema": SCHEMA,
        "campaign_id": timing_data["campaign_id"],
        "role": timing_data["role"],
        "route": timing_data["route"],
        "interface": interface,
        "service_port": port,
        "pcap_sha256": sha256(pcap),
        "timing_json_sha256": sha256(timing),
        "tcpdump_log_sha256": sha256(log),
        "packet_counts": capture_counts(log.read_text(encoding="utf-8")),
    }
    with path.open("x", encoding="utf-8") as destination:
        json.dump(manifest, destination, indent=2)
        destination.write("\n")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("timing", type=Path)
    parser.add_argument("interface")
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    try:
        print(f"pcap_manifest={write_manifest(args.pcap, args.timing, args.interface, args.port)}")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"cannot bind capture to timing evidence: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
