#!/usr/bin/env python3
"""Run a normalized microbenchmark for the overlapping Pre-swap mechanism.

The benchmark keeps curve, native backend, item count, payload construction,
and host process model fixed.  It compares the ParaSwap-derived optimized
independent-session configuration with the aggregate-verification
configuration.  It intentionally does not turn this into an external-paper
speedup claim: external records are accepted only when their normalization
metadata is identical.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from paraswap_lifecycle import (  # noqa: E402
    CLIENT,
    SERVER,
    Config,
    NativePreSigningBackend,
    NATIVE_PRESWAP_MODES,
    canonical_native_mode,
)


NORMALIZED_MODES = {
    "paraswap-derived-optimized-independent": "overlapped-independent-itemwise",
    "oasis-aggregate": "batch-joint-presigning-batch-verification",
}

RANDOMIZATION_DOMAIN = "OASIS-LOCAL-COMPARATOR-RANDOMIZATION-v1"


def ordered_labels(n: int, trial: int, warmup: bool = False) -> list[str]:
    phase = "warmup" if warmup else "trial"
    labels = sorted(
        NORMALIZED_MODES,
        key=lambda label: hashlib.sha256(
            f"{RANDOMIZATION_DOMAIN}|{phase}|{n}|{label}".encode("ascii")
        ).digest(),
    )
    offset = trial % len(labels)
    return labels[offset:] + labels[:offset]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def percent_reduction(baseline: float, candidate: float) -> float:
    if baseline <= 0:
        raise ValueError("baseline must be positive")
    return 100.0 * (baseline - candidate) / baseline


def normalized_row(
    report: object, *, n: int, trial: int, label: str, execution_order: int,
) -> dict[str, object]:
    """Project one native result onto metrics shared by both configurations."""
    if not getattr(report, "accepted", False):
        raise RuntimeError(f"normalized comparator rejected n={n} trial={trial}")
    return {
        "label": label,
        "native_mode": str(getattr(report, "mode")),
        "participants": n,
        "items_per_arc": int(getattr(report, "item_count")),
        "trial": trial,
        "execution_order": execution_order,
        "preparation_digest": str(getattr(report, "preparation_digest")),
        "execution_id": int(getattr(report, "execution_id")),
        "curve": "secp256k1",
        "payload_bytes": 32,
        "wall_ms": float(getattr(report, "wall_ns")) / 1_000_000.0,
        "sent_frames": int(getattr(report, "sent_frames")),
        "received_frames": int(getattr(report, "received_frames")),
        "sent_bytes": int(getattr(report, "sent_bytes")),
        "received_bytes": int(getattr(report, "received_bytes")),
        "verifier_equations": int(getattr(report, "verifier_equations")) + int(
            getattr(report, "server_verifier_equations")
        ),
        "verifier_msm_calls": int(getattr(report, "verifier_msm_calls")) + int(
            getattr(report, "server_verifier_msm_calls")
        ),
        "verifier_msm_terms": int(getattr(report, "native_msm_terms")),
        "verifier_fallbacks": int(getattr(report, "verifier_fallbacks")) + int(
            getattr(report, "server_verifier_fallbacks")
        ),
    }


def validate_rows(rows: list[dict[str, object]]) -> None:
    if not rows:
        raise ValueError("normalized comparator requires non-empty paired rows")
    groups: dict[tuple[int, int], dict[str, dict[str, object]]] = {}
    for row in rows:
        n, trial = row.get("participants"), row.get("trial")
        if type(n) is not int or n < 2 or type(trial) is not int or trial < 0:
            raise ValueError("participants/trial must be valid integers")
        label = row.get("label")
        if label not in NORMALIZED_MODES or row.get("native_mode") != NORMALIZED_MODES[label]:
            raise ValueError("unknown or mismatched comparator configuration")
        if row.get("items_per_arc") != 2 * n - 1 or row.get("curve") != "secp256k1" or row.get("payload_bytes") != 32:
            raise ValueError("comparator workload metadata mismatch")
        wall = row.get("wall_ms")
        if isinstance(wall, bool) or not isinstance(wall, (int, float)) or not math.isfinite(wall) or wall <= 0:
            raise ValueError("wall_ms must be finite and positive")
        digest = row.get("preparation_digest")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("comparator lacks valid Preparation provenance")
        if type(row.get("execution_id")) is not int or not 0 < row["execution_id"] < 2 ** 64:
            raise ValueError("comparator lacks valid execution provenance")
        expected_order = ordered_labels(n, trial).index(label)
        if type(row.get("execution_order")) is not int or row["execution_order"] != expected_order:
            raise ValueError("comparator execution order mismatch")
        group = groups.setdefault((n, trial), {})
        if label in group:
            raise ValueError("duplicate comparator trial/configuration")
        group[label] = row
    trials_by_n: dict[int, set[int]] = {}
    for (n, trial), group in groups.items():
        if set(group) != set(NORMALIZED_MODES):
            raise ValueError("incomplete comparator trial pair")
        for field in ("preparation_digest", "execution_id"):
            if len({row[field] for row in group.values()}) != 1:
                raise ValueError(f"paired comparator {field} mismatch")
        trials_by_n.setdefault(n, set()).add(trial)
    trial_sets = list(trials_by_n.values())
    if any(trials != set(range(len(trials))) for trials in trial_sets) or any(trials != trial_sets[0] for trials in trial_sets):
        raise ValueError("incomplete comparator participant/trial matrix")


def summarize(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    validate_rows(rows)
    grouped: dict[tuple[int, str], list[dict[str, object]]] = {}
    for row in rows:
        grouped.setdefault((int(row["participants"]), str(row["label"])), []).append(row)
    output = []
    for (n, label), values in sorted(grouped.items()):
        output.append({
            "participants": n,
            "items_per_arc": 2 * n - 1,
            "label": label,
            "native_mode": values[0]["native_mode"],
            "trials": len(values),
            "median_wall_ms": statistics.median(float(v["wall_ms"]) for v in values),
            "median_sent_frames": statistics.median(int(v["sent_frames"]) for v in values),
            "median_received_frames": statistics.median(int(v["received_frames"]) for v in values),
            "median_sent_bytes": statistics.median(int(v["sent_bytes"]) for v in values),
            "median_received_bytes": statistics.median(int(v["received_bytes"]) for v in values),
            "median_verifier_equations": statistics.median(
                int(v["verifier_equations"]) for v in values
            ),
            "median_verifier_msm_calls": statistics.median(
                int(v["verifier_msm_calls"]) for v in values
            ),
            "median_verifier_msm_terms": statistics.median(
                int(v["verifier_msm_terms"]) for v in values
            ),
            "total_verifier_fallbacks": sum(
                int(v["verifier_fallbacks"]) for v in values
            ),
        })
    return output


def paired_effects(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    validate_rows(rows)
    by_key: dict[tuple[int, str, int], dict[str, object]] = {}
    for row in rows:
        by_key[(int(row["participants"]), str(row["label"]), int(row["trial"]))] = row
    output = []
    for n in sorted({int(row["participants"]) for row in rows}):
        reductions = []
        baseline_rows = []
        aggregate_rows = []
        for trial in sorted({int(row["trial"]) for row in rows}):
            baseline = by_key.get((n, "paraswap-derived-optimized-independent", trial))
            aggregate = by_key.get((n, "oasis-aggregate", trial))
            baseline_rows.append(baseline)
            aggregate_rows.append(aggregate)
            reductions.append(percent_reduction(
                float(baseline["wall_ms"]), float(aggregate["wall_ms"])
            ))
        if not reductions:
            continue
        output.append({
            "participants": n,
            "items_per_arc": 2 * n - 1,
            "baseline": "paraswap-derived-optimized-independent",
            "candidate": "oasis-aggregate",
            "paired_trials": len(reductions),
            "median_wall_reduction_pct": statistics.median(reductions),
            "mean_wall_reduction_pct": statistics.fmean(reductions),
            "baseline_median_sent_bytes": statistics.median(
                int(row["sent_bytes"]) for row in baseline_rows
            ),
            "candidate_median_sent_bytes": statistics.median(
                int(row["sent_bytes"]) for row in aggregate_rows
            ),
            "interpretation": (
                "Within-artifact normalized contrast only; this is not an "
                "external SLAS or production ParaSwap speedup."
            ),
        })
    return output


def validate_external_metadata(payload: dict[str, object], local: dict[str, object]) -> dict[str, object]:
    required = ("curve", "payload_bytes", "machine_fingerprint")
    missing = [field for field in required if field not in payload]
    if missing:
        return {"status": "not-comparable", "reason": f"missing metadata: {missing}"}
    mismatches = {}
    for field in required:
        if payload[field] != local[field]:
            mismatches[field] = {"local": local[field], "external": payload[field]}
    if mismatches:
        return {"status": "not-comparable", "reason": "normalization mismatch", "mismatches": mismatches}
    return {
        "status": "mechanically-comparable",
        "warning": "No external latency claim is emitted by this artifact.",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--participants", default="3,5,8,16")
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--base-port", type=int, default=22100)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--external-json", type=Path)
    args = parser.parse_args()
    n_values = [int(value) for value in args.participants.split(",") if value]
    if not n_values or any(n < 2 for n in n_values) or len(n_values) != len(set(n_values)):
        parser.error("participants must contain distinct values >= 2")
    if args.trials < 2 or args.warmup < 0:
        parser.error("trials must be >= 2 and warmup must be non-negative")
    if not set(NORMALIZED_MODES.values()) <= NATIVE_PRESWAP_MODES:
        raise RuntimeError("normalized modes are not native supported modes")

    backend = NativePreSigningBackend()
    rows: list[dict[str, object]] = []
    run_index = 0
    for n in n_values:
        for warmup in range(args.warmup):
            for label in ordered_labels(n, warmup, warmup=True):
                mode = NORMALIZED_MODES[label]
                report = backend.execute_arc(0, Config(
                    participants=n,
                    mode=canonical_native_mode(mode),
                    base_port=args.base_port + run_index * 2,
                    seed=f"normalized-warmup-{n}-{warmup}",
                ))
                if not report.accepted:
                    raise RuntimeError(report.error)
                run_index += 1
        for trial in range(args.trials):
            for execution_order, label in enumerate(ordered_labels(n, trial)):
                mode = NORMALIZED_MODES[label]
                report = backend.execute_arc(0, Config(
                    participants=n,
                    mode=canonical_native_mode(mode),
                    base_port=args.base_port + run_index * 2,
                    seed=f"normalized-trial-{n}-{trial}",
                ))
                rows.append(normalized_row(
                    report, n=n, trial=trial, label=label,
                    execution_order=execution_order,
                ))
                run_index += 1

    local_metadata = {
        "curve": "secp256k1",
        "payload_bytes": 32,
        "machine_fingerprint": f"{platform.system()}:{platform.machine()}:{platform.processor()}",
        "client_sha256": sha256(CLIENT),
        "server_sha256": sha256(SERVER),
    }
    external = None
    if args.external_json:
        external = validate_external_metadata(
            json.loads(args.external_json.read_text(encoding="utf-8")),
            local_metadata,
        )
    output = {
        "schema": "oasis-normalized-comparator-v2",
        "measurement_scope": (
            "same native ParaSwap backend, secp256k1, fixed 32-byte message "
            "payload, identical participant/item workload and host process model"
        ),
        "external_claim_policy": "no external speedup without exact normalization metadata",
        "randomization": {
            "domain": RANDOMIZATION_DOMAIN,
            "policy": "deterministic position counterbalancing within each n/trial",
        },
        "metadata": local_metadata,
        "configuration_semantics": NORMALIZED_MODES,
        "warmup": args.warmup,
        "trials": args.trials,
        "samples": rows,
        "summary": summarize(rows),
        "paired_effects": paired_effects(rows),
        "external_comparison": external,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
