#!/usr/bin/env python3
"""Summarize explicit local lifecycle fault/retry counters."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def summarize(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or type(payload.get("outputs_exported")) is not bool:
        raise ValueError(f"{path}: explicit boolean outputs_exported is required")
    rows = payload.get("pre_swap")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{path}: non-empty local pre_swap rows are required")
    counters = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{path}: malformed pre_swap row")
        for key, value in row.items():
            if key.endswith("_failures") or key.endswith("_retries") or key in {
                "retries", "transport_retries", "retransmissions", "retry_count"
            }:
                if type(value) is not int or value < 0:
                    raise ValueError(f"{path}: {key} must be a non-negative integer")
                counters[key] = counters.get(key, 0) + value
    failed = not payload["outputs_exported"]
    return {
        "file": str(path),
        "fault_profile": payload.get("fault_profile", payload.get("fault")),
        "rows": len(rows),
        "outputs_exported": payload["outputs_exported"],
        "failed_parent": failed,
        "counters": counters,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("inputs", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    records = [summarize(path) for path in args.inputs]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({
        "schema": "oasis-fault-profile-report-v1",
        "profiles": records,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"wrote={args.output} profiles={len(records)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
