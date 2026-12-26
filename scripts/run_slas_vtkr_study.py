#!/usr/bin/env python3
"""Measure the experimental SLAS timed-key-release reconstruction, locally."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import secrets
import shutil
import statistics
import subprocess
import time
from dataclasses import replace
from importlib.metadata import version
from pathlib import Path

from slas_vtkr import (
    MAX_ASSETS, MAX_SHARES, MAX_STEPS, Q, commit, force_open, point, trusted_setup, verify,
)


def measure(params, asset_count: int, share_count: int, trial: int) -> dict:
    assets = tuple(secrets.randbelow(Q - 1) + 1 for _ in range(asset_count))
    recipients = tuple(point(s).format() for s in assets)
    start = time.perf_counter_ns()
    commitment, proof = commit(params, assets, share_count)
    committed = time.perf_counter_ns()
    accepted = verify(params, recipients, commitment, proof)
    verified = time.perf_counter_ns()
    if not accepted:
        raise ValueError("VTKR verifier rejected a generated proof")
    opened = force_open(params, commitment)
    settled = time.perf_counter_ns()
    if opened != assets:
        raise ValueError("VTKR ForceOp did not recover every key")
    return {
        "assets": asset_count, "shares_per_asset": share_count, "trial": trial,
        "commit_ns": committed - start, "verify_ns": verified - committed,
        "force_open_ns": settled - verified, "recovered_keys": len(opened),
        "puzzles": 1, "squarings": params.steps,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", default="1,4,8")
    parser.add_argument("--shares", type=int, default=30)
    parser.add_argument("--steps", type=int, default=64)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        counts = tuple(map(int, args.assets.split(",")))
    except ValueError:
        parser.error("--assets must be comma-separated integers")
    if (any(not 1 <= c <= MAX_ASSETS for c in counts) or len(counts) != len(set(counts))
            or not 2 <= args.shares <= MAX_SHARES or args.shares % 2
            or not 1 <= args.steps <= MAX_STEPS or args.trials < 1 or args.warmup < 0
            or args.output.exists() or args.output.is_symlink()):
        parser.error("invalid workload, trial counts or output already exists")
    openssl = shutil.which(args.openssl)
    if not openssl:
        parser.error("OpenSSL executable not found")

    start = time.perf_counter_ns()
    params = trusted_setup(args.steps, openssl)
    setup_ns = time.perf_counter_ns() - start
    # Correctness controls are excluded from the timed samples.
    assets = (11, 23)
    public = tuple(point(s).format() for s in assets)
    c, p = commit(params, assets, 6)
    corrupted = replace(p, z2=p.z2 + 1)
    if (not verify(params, public, c, p) or force_open(params, c) != assets
            or verify(params, public, c, corrupted) or verify(params, public[::-1], c, p)):
        raise ValueError("VTKR positive or negative control reached an unexpected outcome")

    samples = [
        sample for count in counts for trial in range(-args.warmup, args.trials)
        if (sample := measure(params, count, args.shares, trial))["trial"] >= 0
    ]
    summary = []
    for count in counts:
        rows = [s for s in samples if s["assets"] == count]
        summary.append({"assets": count, "trials": len(rows), **{
            f"median_{phase}": statistics.median(s[phase] for s in rows)
            for phase in ("commit_ns", "verify_ns", "force_open_ns")
        }})
    report = {
        "schema": "oasis-slas-vtkr-prototype-local-v1",
        "source": "Wang et al., DOI 10.1109/TIFS.2026.3707794, Section V-A and Figures 3-6",
        "scope": "Local VTKR algorithm reconstruction with experimental keys; no Asset Lock network or ledger.",
        "parameters": {"modulus_bits": params.modulus.bit_length(), "steps": params.steps,
                       "shares": args.shares, "threshold": args.shares // 2 + 1, "curve": "secp256k1",
                       "trials": args.trials, "warmup": args.warmup},
        "implementation": {"host": platform.platform(), "python": platform.python_version(),
                           "coincurve": version("coincurve"), "pycryptodome": version("pycryptodome"),
                           "openssl": subprocess.check_output([openssl, "version"], text=True).strip(),
                           "openssl_sha256": hashlib.sha256(Path(openssl).read_bytes()).hexdigest()},
        "instantiation": [
            "EC-DH/HKDF-SHA256 wrapping with AES-SIV instead of unspecified scalar ElGamal encoding.",
            "128-bit Fiat-Shamir challenge with wide integer masking and transcript-bound encoding.",
            "Trusted one-time safe-prime RSA parameter generation; its cost is reported separately.",
        ],
        "limitations": [
            "Not the original SLAS implementation or an audited proof of the concrete instantiation.",
            "No timed-privacy calibration, on-chain settlement, frame timings, or equivalent-workload comparison.",
            "Do not compare Python VTKR timings directly with native BJP microbenchmarks.",
        ],
        "setup_ns": setup_ns,
        "negative_controls": ["modified equality-proof response", "reordered intended public keys"],
        "source_sha256": {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                          for name in ("slas_vtkr.py", Path(__file__).name)},
        "summary": summary, "samples": samples,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"wrote {len(samples)} verified VTKR samples to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
