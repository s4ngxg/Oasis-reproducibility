#!/usr/bin/env python3
"""Print a matched two-role WAN schedule. Does not launch or contact hosts."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
from pathlib import Path

from analyze_fixed_load_fault_matrix import PARTICIPANTS, PAIRS, PROFILES
from analyze_pcap_threshold import ITEM_COUNTS, MODES as PCAP_MODES
from run_cloud_campaign import DEFAULT_MODES, EXPECTED_AWS_REGIONS


FINAL = "results/cloud/final"
PCAP = "results/cloud/pcap"
NETWORK = "results/cloud/native-network"
ROLES = ("server", "client")


def role_outputs(campaign: str, group: str, role: str) -> list[str]:
    base = f"{campaign}-{role}"
    if group == "fault":
        paths = [f"{NETWORK}/{base}{suffix}" for suffix in ("-manifest.json", ".outcomes.json", ".json")]
        if role == "server":
            paths.append(f"{NETWORK}/{base}-tc.txt")
        return paths
    files = [f"{FINAL}/{base}.json"]
    if group == "pcap":
        files.extend(f"{PCAP}/{base}{suffix}" for suffix in (".pcap", ".capture.json"))
    return files


def campaign_plan(args: argparse.Namespace) -> dict:
    campaigns = []
    pcap_prefixes = {}
    groups = {"primary": [], "load-1024": [], "comparator": [], "fault": []}
    for route, placement in EXPECTED_AWS_REGIONS.items():
        prefix = f"{args.label}-{route}"
        pcap_prefixes[route] = f"{prefix}-threshold"
        matrix = [("h2", "primary"), ("h2", "load-1024"), ("comparator", "comparator")]
        matrix.extend(("pcap", f"pcap-k{k}-{mode}") for k in ITEM_COUNTS for mode in PCAP_MODES)
        matrix.extend(("fault", mode) for mode in PROFILES)
        for group, profile in matrix:
            seed = pcap_prefixes[route] if group == "pcap" else (
                f"{prefix}-netem" if group == "fault" else f"{prefix}-{profile}"
            )
            campaign = f"{seed}-{profile}" if group in {"pcap", "fault"} else seed
            role_commands = {}
            for role in ROLES:
                client_region = route[:2]
                auth_role = f"server_{client_region}" if role == "server" else client_region
                interface_role = "server" if role == "server" else client_region
                auth = getattr(args, f"{auth_role}_auth")
                interface = getattr(args, f"{interface_role}_interface")
                environment = {"BASE_PORT": "9300", "WORKER_COUNT": str(args.workers),
                               "MAX_QUEUE": "0", "NETWORK_INTERFACE": interface, "SKIP_BUILD": "1"}
                if group == "fault":
                    environment.update(NETWORK_PROFILE=profile, PROFILE_ENDPOINT="server", OUTPUT_DIR=NETWORK,
                                       PARTICIPANTS=",".join(map(str, PARTICIPANTS)), PAIRS=str(PAIRS),
                                       TRIALS="20", WARMUP="5", MODES=",".join(DEFAULT_MODES),
                                       IO_TIMEOUT_MS="900000", PROCESS_TIMEOUT_SECONDS="930")
                    script_args = ["scripts/run_native_network_profile_role.sh", role, route, seed, auth]
                else:
                    script_args = ["scripts/run_final_evidence_role.sh", role, route, profile, seed, auth]
                if role == "client":
                    script_args.append(str(args.server_ip))
                command = ["env", *(f"{key}={value}" for key, value in environment.items()), "bash", *script_args]
                role_commands[role] = {
                    "expected_region": placement[role], "argv": command, "shell": shlex.join(command),
                    "evidence": role_outputs(campaign, group, role),
                }
            campaigns.append({"campaign_id": campaign, "route": route, "group": group,
                              "profile": profile, "roles": role_commands})
            if group != "pcap":
                groups["fault" if group == "fault" else profile].extend((
                    {"comparator": "--timing", "fault": "--pair"}.get(group, f"--{profile}"),
                    *(role_commands[role]["evidence"][0] for role in ("client", "server")),
                ))

    analyses = {
        "pcap": [
            "analyze_pcap_threshold.py",
            *(token for route, prefix in pcap_prefixes.items()
              for token in ("--" + route.replace("_", "-") + "-prefix", prefix)),
            "--timing-dir", FINAL, "--pcap-dir", PCAP, "--out", f"results/{args.label}-pcap-threshold.json",
        ],
        "h2": ["analyze_h2_rerun.py", *groups["primary"], *groups["load-1024"],
               "--out", f"results/{args.label}-h2.json"],
        "comparator": ["analyze_overlapped_comparator.py", *groups["comparator"],
                       "--out", f"results/{args.label}-comparator.json"],
        "fault": ["analyze_fixed_load_fault_matrix.py", *groups["fault"],
                  "--out", f"results/{args.label}-netem.json"],
    }
    return {
        "schema": "oasis-review-wan-plan-v1", "service_port": 9300,
        "scope": "Offline command plan for TODO items 1-4; not evidence of execution.",
        "execution_order": (
            "Complete campaigns in listed order. Start the server first, then its client. "
            "Advance only after both roles exit; stop on an unexplained failure. "
            "Do not reuse campaign IDs or run two routes on the shared port at once."
        ),
        "campaigns": campaigns,
        "analysis_commands_after_copying_evidence": {
            key: shlex.join(["python3", f"scripts/{command[0]}", *command[1:]])
            for key, command in analyses.items()
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, help="unique run label (e.g. review-20270115a)")
    parser.add_argument("--server-ip", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--workers", required=True, type=int, help="fixed stage worker limit")
    for role in ("server", "eu", "sg"):
        parser.add_argument(f"--{role}-interface", required=True)
    for role in ("server-eu", "server-sg", "eu", "sg"):
        parser.add_argument(f"--{role}-auth", required=True, help="remote role-specific CURVE directory")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", args.label) or not 1 <= args.workers <= 1024:
        parser.error("label must be a portable ID of at most 80 characters and workers in [1, 1024]")
    if any(not re.fullmatch(r"[A-Za-z0-9_.:-]+", getattr(args, f"{role}_interface"))
           for role in ("server", "eu", "sg")):
        parser.error("invalid interface name")
    try:
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(campaign_plan(args), output, indent=2)
            output.write("\n")
    except OSError as error:
        parser.exit(1, f"cannot write WAN plan: {error}\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
