#!/usr/bin/env python3
"""Paired local Anvil integration timing; no full-swap or WAN claim."""

import argparse
import hashlib
import json
import math
import random
import re
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MODES = ("phase-coalesced-itemwise", "batch-joint-presigning-batch-verification")
PROVENANCE_FIELDS = (
    "client_binary_sha256", "server_binary_sha256", "script_sha256",
    "preparation_source_sha256", "lifecycle_source_sha256",
)


def require_digest(value: object, field: str, prefix: str = "") -> None:
    if not isinstance(value, str) or re.fullmatch(prefix + r"[0-9a-fA-F]{64}", value) is None:
        raise ValueError(f"Anvil {field} must be a 32-byte hexadecimal digest")


def ci(values: list[float], seed: int = 9380) -> list[float]:
    if len(values) < 2 or not all(math.isfinite(value) for value in values):
        raise ValueError("bootstrap CI requires at least two finite values")
    rng = random.Random(seed)
    draws = sorted(statistics.median(rng.choices(values, k=len(values)))
                   for _ in range(5000))
    return [draws[125], draws[4874]]


def validate_e2e_evidence(
    evidence: dict[str, Any], *, expected_mode: str, expected_participants: int,
) -> None:
    """Reject a timing row unless its local-chain transaction really completed."""
    if evidence.get("schema") != "oasis-anvil-e2e-v1":
        raise ValueError("Anvil row has an unexpected schema")
    if evidence.get("mode") != expected_mode:
        raise ValueError("Anvil row mode does not match the paired schedule")
    lifecycle = evidence.get("lifecycle")
    transaction = evidence.get("transaction")
    timing = evidence.get("timing")
    provenance = evidence.get("provenance")
    preparation = evidence.get("preparation")
    if not all(isinstance(value, dict) for value in
               (lifecycle, transaction, timing, provenance, preparation)):
        raise ValueError("Anvil row is missing required evidence objects")
    if evidence.get("public_chain") is not False or provenance.get("public_chain") is not False:
        raise ValueError("Anvil study accepts only local-chain evidence")
    if evidence.get("chain") != "anvil-local-ethereum" or evidence.get("chain_id") != 31337:
        raise ValueError("Anvil row has an unexpected local chain identity")
    if lifecycle.get("phase") != "complete" or lifecycle.get("outputs_exported") is not True:
        raise ValueError("Anvil lifecycle did not export a complete vector")
    if type(transaction.get("receipt_status")) is not int or transaction["receipt_status"] != 1:
        raise ValueError("Anvil transaction has no successful receipt")
    require_digest(transaction.get("tx_hash"), "transaction hash", prefix="0x")
    if type(transaction.get("block_number")) is not int or transaction["block_number"] < 1:
        raise ValueError("Anvil transaction has no mined block")
    hprep = preparation.get("hprep")
    require_digest(hprep, "Preparation digest")
    if lifecycle.get("preparation_digest") != hprep:
        raise ValueError("lifecycle and Preparation digests differ")
    if (type(evidence.get("participants")) is not int or
            evidence["participants"] != expected_participants):
        raise ValueError("Anvil participant count does not match the study")
    for field in ("t_pre_ms", "t_total_ms", "broadcast_receipt_ms"):
        value = timing.get(field)
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError(f"Anvil timing field {field} is not finite")
        if value <= 0:
            raise ValueError(f"Anvil timing field {field} must be positive")
    if timing["t_total_ms"] < timing["t_pre_ms"] + timing["broadcast_receipt_ms"]:
        raise ValueError("Anvil component timings exceed total time")
    if timing.get("claim_refund_measured") is not False:
        raise ValueError("Anvil component gate does not measure claim/refund")
    for field in PROVENANCE_FIELDS:
        require_digest(provenance.get(field), field)
    for field in ("data_sha256", "eip155_message_hash"):
        require_digest(transaction.get(field), field)
    if lifecycle.get("native_item_message_digest") != transaction["eip155_message_hash"]:
        raise ValueError("native item digest differs from Ethereum signing digest")
    if provenance.get("private_key_recorded") is not False:
        raise ValueError("Anvil evidence must not record the development key")


def paired_reductions(rows: list[dict[str, Any]], field: str) -> list[float]:
    by_trial: dict[tuple[int, str], float] = {}
    for row in rows:
        if type(row.get("trial")) is not int or row["trial"] < 0:
            raise ValueError("Anvil trial must be a non-negative integer")
        key = (row["trial"], str(row["mode"]))
        if key in by_trial:
            raise ValueError(f"duplicate Anvil row for trial/mode {key}")
        value = row["timing"][field]
        if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
            raise ValueError("paired Anvil timings must be positive and finite")
        by_trial[key] = float(value)
    reductions = []
    trials = sorted({int(row["trial"]) for row in rows})
    for trial in trials:
        modes = {mode for (row_trial, mode) in by_trial if row_trial == trial}
        if modes != set(MODES):
            raise ValueError(f"incomplete Anvil pair for trial {trial}")
        baseline = by_trial.get((trial, MODES[0]))
        candidate = by_trial.get((trial, MODES[1]))
        if baseline is None or candidate is None:
            raise ValueError(f"missing paired Anvil row for trial {trial}")
        if baseline <= 0:
            raise ValueError(f"baseline timing is not positive for trial {trial}")
        reductions.append(100.0 * (baseline - candidate) / baseline)
    return reductions


def validate_paired_contexts(rows: list[dict[str, Any]]) -> None:
    """Ensure paired modes used the same chain/workload context per trial."""
    fields = (
        "preparation_digest",
        "chain_id",
        "nonce",
        "data_sha256",
        "eip155_message_hash",
    )
    grouped: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(int(row["trial"]), []).append(row)
    for trial, pair in grouped.items():
        if len(pair) != len(MODES) or {row["mode"] for row in pair} != set(MODES):
            raise ValueError(f"incomplete context pair for trial {trial}")
        for field in fields:
            if any(row.get(field) is None for row in pair):
                raise ValueError(f"missing paired Anvil context field: {field}")
            values = {row.get(field) for row in pair}
            if len(values) != 1:
                raise ValueError(
                    f"paired Anvil context differs at trial {trial}: {field}"
                )


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if not rows:
        raise ValueError("Anvil study has no rows")
    summaries: dict[str, Any] = {}
    for field in ("t_pre_ms", "t_total_ms", "broadcast_receipt_ms"):
        by_mode = {
            mode: [float(r["timing"][field]) for r in rows if r["mode"] == mode]
            for mode in MODES
        }
        if any(len(values) < 2 for values in by_mode.values()):
            raise ValueError("each Anvil mode needs at least two observations")
        reductions = paired_reductions(rows, field)
        summaries[field] = {
            "median_by_mode": {
                mode: statistics.median(values) for mode, values in by_mode.items()
            },
            "median_ci95_by_mode": {
                mode: ci(values) for mode, values in by_mode.items()
            },
            "paired_median_reduction_pct": statistics.median(reductions),
            "paired_median_reduction_ci95_pct": ci(reductions),
        }
    return summaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--participants", type=int, choices=(3, 5), default=3)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.trials < 2:
        parser.error("at least two paired trials are required")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    rows = []
    provenance = None
    for trial in range(args.trials):
        for position, mode in enumerate(MODES if trial % 2 == 0 else MODES[::-1]):
            path = args.output_dir / f"trial-{trial:03d}-{mode}.json"
            subprocess.run([
                sys.executable, str(ROOT / "scripts/run_anvil_e2e.py"),
                "--participants", str(args.participants), "--mode", mode,
                "--output", str(path),
            ], check=True, timeout=180)
            evidence = json.loads(path.read_text(encoding="utf-8"))
            validate_e2e_evidence(
                evidence,
                expected_mode=mode,
                expected_participants=args.participants,
            )
            row_provenance = {field: evidence["provenance"][field]
                              for field in PROVENANCE_FIELDS}
            if provenance is None:
                provenance = row_provenance
            elif provenance != row_provenance:
                raise ValueError("Anvil source/binary provenance changed within the study")
            rows.append({"trial": trial, "position": position, "mode": mode,
                         "file": path.name,
                         "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                         "timing": evidence["timing"],
                         "receipt_status": evidence["transaction"]["receipt_status"],
                         "tx_hash": evidence["transaction"]["tx_hash"],
                         "preparation_digest": evidence["preparation"]["hprep"],
                         "chain_id": evidence["chain_id"],
                         "nonce": evidence["transaction"]["nonce"],
                         "data_sha256": evidence["transaction"]["data_sha256"],
                         "eip155_message_hash": evidence["transaction"]["eip155_message_hash"],
                         "client_binary_sha256": evidence["provenance"]["client_binary_sha256"],
                         "server_binary_sha256": evidence["provenance"]["server_binary_sha256"]})
    validate_paired_contexts(rows)
    if len(rows) != args.trials * len(MODES):
        raise ValueError("Anvil observation count does not match the paired schedule")
    summaries = summarize_rows(rows)
    report = {
        "schema": "oasis-anvil-study-v1", "paired_trials": args.trials,
        "participants": args.participants, "rows": rows, "summaries": summaries,
        "scope": "measured native Pre-swap plus local Ethereum submission/receipt; not full atomic swap",
        "public_chain": False, "claim_refund_measured": False,
        "confirmation_policy": "fresh local Anvil with default automining per observation",
        "inference": "exploratory paired bootstrap, within local study only",
        "provenance": provenance,
        "validation": {
            "successful_receipt_required": True,
            "complete_vector_required": True,
            "paired_by": "trial identifier, not row order",
            "paired_context_fields": [
                "preparation_digest", "chain_id", "nonce", "data_sha256",
                "eip155_message_hash",
            ],
            "private_key_recorded": False,
        },
    }
    (args.output_dir / "summary.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(f"wrote={args.output_dir / 'summary.json'}")


if __name__ == "__main__":
    main()
