#!/usr/bin/env python3
"""Profile the k=9 to k=15 comparator discontinuity locally.

This is a light diagnostic, not a replacement for the WAN campaign.  It uses
the same native backend and records child CPU, frame/byte counts, session
counts, verifier work, and explicit queue-attribution status at intermediate
item counts k={5,9,11,13,15,17,23,31}.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import resource
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from paraswap_lifecycle import Config, NativePreSigningBackend  # noqa: E402


DEFAULT_N = (3, 5, 6, 7, 8, 9, 12, 16)
DEFAULT_MODES = (
    "reference-itemwise",
    "phase-coalesced-itemwise",
    "phase-coalesced-batch-verification",
    "batch-joint-presigning-batch-verification",
)

RANDOMIZATION_DOMAIN = "OASIS-LOCAL-DISCONTINUITY-RANDOMIZATION-v1"


def ordered_modes(n: int, trial: int, modes: list[str], warmup: bool = False) -> list[str]:
    phase = "warmup" if warmup else "trial"
    base = sorted(
        modes,
        key=lambda mode: hashlib.sha256(
            f"{RANDOMIZATION_DOMAIN}|{phase}|{n}|{mode}".encode("ascii")
        ).digest(),
    )
    offset = trial % len(base)
    return base[offset:] + base[:offset]


def item_counts(values: list[int] | tuple[int, ...]) -> list[int]:
    if not values or any(value < 2 for value in values):
        raise ValueError("participants must contain values >= 2")
    return [2 * value - 1 for value in values]


def child_cpu_ms(before: resource.struct_rusage, after: resource.struct_rusage) -> tuple[float, float]:
    return (
        (after.ru_utime - before.ru_utime) * 1000.0,
        (after.ru_stime - before.ru_stime) * 1000.0,
    )


def measure(backend: NativePreSigningBackend, n: int, mode: str,
            trial: int, base_port: int, execution_order: int) -> dict[str, object]:
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    report = backend.execute_arc(0, Config(
        participants=n,
        mode=mode,
        base_port=base_port,
        seed=f"discontinuity-{n}-{trial}",
    ))
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if not report.accepted:
        raise RuntimeError(
            f"discontinuity profile failed n={n} mode={mode}: {report.error}"
        )
    user_ms, system_ms = child_cpu_ms(before, after)
    return {
        "participants": n,
        "items_per_arc": 2 * n - 1,
        "mode": mode,
        "trial": trial,
        "execution_order": execution_order,
        "wall_ms": report.wall_ns / 1_000_000.0,
        "child_user_ms": user_ms,
        "child_system_ms": system_ms,
        "logical_sessions": report.logical_sessions,
        "logical_messages": report.logical_messages,
        "sent_frames": report.sent_frames,
        "received_frames": report.received_frames,
        "sent_bytes": report.sent_bytes,
        "received_bytes": report.received_bytes,
        "verifier_equations": report.verifier_equations + report.server_verifier_equations,
        "verifier_msm_calls": report.verifier_msm_calls + report.server_verifier_msm_calls,
        "verifier_msm_terms": report.native_msm_terms,
        "queue_wait_ms": None,
        "queue_wait_status": "not-applicable-direct-native-pair",
        "syscall_profile_status": "not-collected-in-light-profile",
    }


def summarize(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    grouped: dict[tuple[int, str], list[dict[str, object]]] = {}
    for row in rows:
        grouped.setdefault((int(row["items_per_arc"]), str(row["mode"])), []).append(row)
    output = []
    for (k, mode), values in sorted(grouped.items()):
        output.append({
            "items_per_arc": k,
            "participants": (k + 1) // 2,
            "mode": mode,
            "trials": len(values),
            "median_wall_ms": statistics.median(float(v["wall_ms"]) for v in values),
            "median_child_user_ms": statistics.median(float(v["child_user_ms"]) for v in values),
            "median_child_system_ms": statistics.median(float(v["child_system_ms"]) for v in values),
            "median_logical_sessions": statistics.median(int(v["logical_sessions"]) for v in values),
            "median_logical_messages": statistics.median(int(v["logical_messages"]) for v in values),
            "median_sent_frames": statistics.median(int(v["sent_frames"]) for v in values),
            "median_received_frames": statistics.median(int(v["received_frames"]) for v in values),
            "median_sent_bytes": statistics.median(int(v["sent_bytes"]) for v in values),
            "median_received_bytes": statistics.median(int(v["received_bytes"]) for v in values),
            "median_verifier_equations": statistics.median(int(v["verifier_equations"]) for v in values),
            "median_verifier_msm_calls": statistics.median(int(v["verifier_msm_calls"]) for v in values),
        })
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--participants", default=",".join(map(str, DEFAULT_N)))
    parser.add_argument("--modes", default=",".join(DEFAULT_MODES))
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--base-port", type=int, default=23100)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    participants = [int(value) for value in args.participants.split(",") if value]
    modes = [value.strip() for value in args.modes.split(",") if value.strip()]
    item_counts(participants)
    if args.trials < 1 or args.warmup < 0:
        parser.error("trials must be positive and warmup non-negative")
    if any(not mode for mode in modes):
        parser.error("modes must be non-empty")

    backend = NativePreSigningBackend()
    run_index = 0
    for n in participants:
        for warmup in range(args.warmup):
            for execution_order, mode in enumerate(
                ordered_modes(n, warmup, modes, warmup=True)
            ):
                measure(
                    backend, n, mode, -warmup - 1,
                    args.base_port + run_index * 2, execution_order,
                )
                run_index += 1
    rows = []
    for trial in range(args.trials):
        for n in participants:
            for execution_order, mode in enumerate(ordered_modes(n, trial, modes)):
                rows.append(measure(
                    backend, n, mode, trial,
                    args.base_port + run_index * 2, execution_order,
                ))
                run_index += 1
    output = {
        "schema": "oasis-discontinuity-profile-v1",
        "scope": "local native direct pair diagnostic; not WAN evidence",
        "participants": participants,
        "items_per_arc": item_counts(participants),
        "modes": modes,
        "trials": args.trials,
        "warmup": args.warmup,
        "randomization": {
            "domain": RANDOMIZATION_DOMAIN,
            "policy": "deterministic position counterbalancing within each n/trial",
        },
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "queue_wait": "not measured because this direct runner has no gateway queue",
            "syscalls": "not measured; use the separate syscall profile",
        },
        "samples": rows,
        "summary": summarize(rows),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
