#!/usr/bin/env python3
"""Link reconstructed SLAS key admission, native SRITL and simulated settlement."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import resource
import secrets
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

from coincurve import PublicKey

from run_slas_swap_lock_study import BIN, SLAS, TPC, exchange, sha256
from slas_vtkr import Q, Parameters, commit, force_open, point, scalar, trusted_setup, verify
from verify_independent_oracle import Point, decode_compressed, encode_compressed


DOMAIN = b"OASIS-SLAS-LIFECYCLE-FIXTURE-v1\0"


def digest(label: bytes, *fields: bytes) -> bytes:
    return hashlib.sha256(DOMAIN + label + b"\0" + b"".join(fields)).digest()


def relic(key: PublicKey) -> bytes:
    return encode_compressed(Point(*key.point()))


def decode_relic(value: bytes) -> PublicKey:
    parsed = decode_compressed(value)
    return PublicKey.from_point(parsed.x, parsed.y)


def challenge(nonce: bytes, key: bytes, message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(nonce + key + message).digest(), "big") % Q


def sample_scalar() -> int:
    return secrets.randbelow(Q - 1) + 1


def sign(secret: int, message: bytes) -> bytes:
    r = sample_scalar()
    nonce = relic(point(r))
    e = challenge(nonce, relic(point(secret)), message)
    return nonce + scalar((r + e * secret) % Q)


def signature_valid(public: bytes, message: bytes, wire: bytes) -> bool:
    if len(wire) != 65:
        return False
    try:
        r, s = wire[:33], int.from_bytes(wire[33:], "big")
        e = challenge(r, public, message)
        if not 0 < s < Q:
            return False
        terms = [decode_relic(r)]
        if e:
            terms.append(decode_relic(public).multiply(scalar(e)))
        return PublicKey.combine_keys(terms).point() == point(s).point()
    except (ArithmeticError, ValueError):
        return False


@dataclass(frozen=True)
class Asset:
    owner: int
    amount: int
    funder: bytes
    counterparty: bytes
    joint: bytes
    freeze: bytes
    swap: bytes
    refund: bytes


def asset_for(session: bytes, index: int, owner: int, client: PublicKey, server: PublicKey) -> Asset:
    funder, counterparty = (client, server) if owner == 0 else (server, client)
    source, target = relic(funder), relic(counterparty)
    joint = relic(PublicKey.combine_keys((client, server)))
    amount = 1000 + index
    common = (session, bytes([index, owner]), amount.to_bytes(4, "big"))
    return Asset(owner, amount, source, target, joint,
                 digest(b"freeze", *common, source, joint),
                 digest(b"swap", *common, joint, target),
                 digest(b"refund", *common, joint, source))


class Ledger:
    """A one-spend-per-lock oracle with a controlled fixture clock, not a blockchain."""

    def __init__(self, assets: tuple[Asset, ...], cutoff: int):
        self.assets = assets
        self.cutoff = cutoff
        self.state = ["unfunded"] * len(assets)
        self.paid = [0, 0]

    def fund(self, i: int, signature: bytes) -> bool:
        asset = self.assets[i]
        if self.state[i] != "unfunded" or not signature_valid(asset.funder, asset.freeze, signature):
            return False
        self.state[i] = "funded"
        return True

    def settle(self, i: int, signature: bytes, *, tick: int, refund: bool) -> bool:
        asset = self.assets[i]
        if self.state[i] != "funded" or refund != (tick >= self.cutoff):
            return False
        if not signature_valid(asset.joint, asset.refund if refund else asset.swap, signature):
            return False
        self.state[i] = "refunded" if refund else "swapped"
        self.paid[asset.owner if refund else 1 - asset.owner] += asset.amount
        return True


def encode_key_vector(keys: tuple[int, ...]) -> bytes:
    return b"OASISA01" + len(keys).to_bytes(4, "big") + b"".join(map(scalar, keys))


def exercise(root: Path, steps: tuple[Parameters, Parameters], shares: int, count: int,
             trial: int, execution: int, scenario: str) -> dict:
    session = secrets.token_bytes(32)
    split = (count + 1) // 2
    keys = tuple(tuple(sample_scalar() for _ in range(count)) for _ in range(2))
    public = tuple(tuple(point(s) for s in group) for group in keys)
    point_wire = b"".join(relic(key) for group in public for key in group)
    assets = tuple(asset_for(session, i, int(i >= split), public[0][i], public[1][i]) for i in range(count))

    started = time.perf_counter_ns()
    for role in range(2):
        for i, secret in enumerate(keys[role]):
            encoded = relic(public[role][i])
            message = digest(b"key-ownership", session, bytes([role, i]), encoded)
            if not signature_valid(encoded, message, sign(secret, message)):
                raise ValueError("address proof of possession rejected")
    pop_ns = time.perf_counter_ns() - started
    # Each party locks the key shares needed to refund the *peer's* assets.
    locked = (keys[0][split:], keys[1][:split])
    expected = (tuple(key.format() for key in public[0][split:]),
                tuple(key.format() for key in public[1][:split]))
    prepared = []
    phase = []
    for i, params in enumerate(steps):
        started = time.perf_counter_ns()
        c, p = commit(params, locked[i], shares)
        committed = time.perf_counter_ns()
        if not verify(params, expected[i], c, p):
            raise ValueError("peer rejected the Asset Lock key commitment")
        phase.append({"owner_of_locked_shares": i, "keys": len(locked[i]), "puzzles": 1,
                      "commit_ns": committed - started, "verify_ns": time.perf_counter_ns() - committed})
        prepared.append(c)
    cutoff = max(params.steps for params in steps)
    ledger = Ledger(assets, cutoff)
    started = time.perf_counter_ns()
    for i, asset in enumerate(assets):
        if not ledger.fund(i, sign(keys[asset.owner][i], asset.freeze)):
            raise ValueError("funding signature rejected")
    freeze_ns = time.perf_counter_ns() - started
    native = exchange(SLAS, root, b"".join(item.swap for item in assets), execution,
                      with_swap=scenario == "swap",
                      provision=(*map(encode_key_vector, keys), point_wire))

    if scenario == "swap":
        vectors = native.pop("fixture_signatures")
        signed = vectors["client"] + vectors["server"]
        started = time.perf_counter_ns()
        # A valid signature under one admitted asset key cannot settle another.
        if ledger.settle(1, signed[:65], tick=0, refund=False):
            raise ValueError("cross-asset signature was accepted")
        for i in range(count):
            wire = signed[i * 65:(i + 1) * 65]
            if not ledger.settle(i, wire, tick=0, refund=False) or ledger.settle(i, wire, tick=0, refund=False):
                raise ValueError("settlement signature rejected or replay accepted")
        wait_ns, consume_ns = [], time.perf_counter_ns() - started
    else:
        wait_ns = []
        recovered = []
        for params, c, group in zip(steps, prepared, locked):
            started = time.perf_counter_ns()
            answer = force_open(params, c)
            wait_ns.append(time.perf_counter_ns() - started)
            if tuple(point(value).format() for value in answer) != tuple(point(value).format() for value in group):
                raise ValueError("ForceOpen did not yield the expected key shares")
            recovered.append(answer)
        partner_keys = recovered[1] + recovered[0]
        started = time.perf_counter_ns()
        for i, asset in enumerate(assets):
            secret = (keys[asset.owner][i] + partner_keys[i]) % Q
            if not secret or relic(point(secret)) != asset.joint:
                raise ValueError("recovered refund key does not match the admitted joint key")
            wire = sign(secret, asset.refund)
            if (ledger.settle(i, wire, tick=cutoff - 1, refund=True)
                    or not ledger.settle(i, wire, tick=cutoff, refund=True)
                    or ledger.settle(i, wire, tick=cutoff, refund=True)):
                raise ValueError("timeout ledger failed its deadline or replay rule")
        consume_ns = time.perf_counter_ns() - started
    target = "swapped" if scenario == "swap" else "refunded"
    expected_receipts = [sum(asset.amount for asset in assets if asset.owner == owner) for owner in range(2)]
    if scenario == "swap":
        expected_receipts.reverse()
    if ledger.state != [target] * count or ledger.paid != expected_receipts:
        raise ValueError("fixture settlement missed a payout")
    return {
        "items": count, "group_sizes": [split, count - split], "trial": trial, "scenario": scenario,
        "asset_keybook_sha256": hashlib.sha256(point_wire).hexdigest(), "admitted_same_native_keys": True,
        "pop_ns": pop_ns, "asset_lock_checks": phase, "fixture_freeze_ns": freeze_ns,
        "native": native, "force_open_ns": wait_ns, "fixture_settlement_ns": consume_ns,
        "fixture_payouts": ledger.paid, "settled_assets": count,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--items", default="5,9,15,31")
    parser.add_argument("--trials", type=int, default=2)
    parser.add_argument("--shares", type=int, default=30)
    parser.add_argument("--steps", type=int, default=64)
    parser.add_argument("--step-slack", type=int, default=16)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        counts = [int(k) for k in args.items.split(",")]
    except ValueError:
        parser.error("--items must be comma-separated integers")
    openssl = shutil.which(args.openssl)
    if (not openssl or not 1 <= args.trials or not 2 <= args.shares <= 64 or args.shares % 2
            or not 1 <= args.steps <= 4096 or not 1 <= args.step_slack <= 4096
            or len(counts) != len(set(counts)) or any(k not in range(3, 128, 2) for k in counts)
            or args.output.exists() or args.output.is_symlink()):
        parser.error("invalid counts, step limits, OpenSSL or output path")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    started = time.perf_counter_ns()
    short = trusted_setup(args.steps, openssl)
    long = replace(short, steps=short.steps + args.step_slack,
                   delayed=pow(short.delayed, 1 << args.step_slack, short.modulus))
    setup_ns = time.perf_counter_ns() - started
    samples = []
    with tempfile.TemporaryDirectory(prefix="oasis-slas-lifecycle-") as name:
        root = Path(name)
        subprocess.run([str(BIN / "curve_keygen"), str(root / "auth")], check=True, capture_output=True)
        keys = (tuple(sample_scalar() for _ in range(5)), tuple(sample_scalar() for _ in range(5)))
        admitted = b"".join(relic(point(s)) for group in keys for s in group)
        exchange(SLAS, root, bytes(range(160)), 0, fault="fixture-key",
                 provision=(*map(encode_key_vector, keys), admitted))
        for k in counts:
            for trial in range(args.trials):
                for scenario in ("swap", "timeout"):
                    samples.append(exercise(root, (short, long), args.shares, k, trial, len(samples) + 1, scenario))
    files = [Path(__file__), Path(__file__).with_name("slas_vtkr.py"),
             Path(__file__).with_name("run_slas_swap_lock_study.py"), TPC / "src/slas_swap_lock.c",
             TPC / "src/slas_sritl.c"]
    report = {
        "schema": "oasis-slas-lifecycle-fixture-v1",
        "reference": "Wang et al., DOI 10.1109/TIFS.2026.3707794, Figures 3-11",
        "scope": "Linked VTKR reconstruction and native SRITL over loopback TCP, with a controlled ledger oracle.",
        "platform": platform.platform(), "modulus_bits": short.modulus.bit_length(),
        "parameters": {"shares": args.shares, "threshold": args.shares // 2 + 1,
                       "short_steps": short.steps, "long_steps": long.steps, "trials_per_scenario": args.trials},
        "setup_ns": setup_ns,
        "negative_controls": ["admitted key substitution", "cross-asset signature on swap branch",
                              "premature refund", "second spend after settlement"],
        "limitations": [
            "The Figure 8 verification grouping follows each actual committed share vector.",
            "Timeout branches conservatively use the later puzzle step count as a logical ledger cutoff.",
            "VTKR uses the documented prototype encoding, not the original SLAS authors' code.",
            "No chain transactions, calibrated time-lock privacy, or like-for-like full swap benchmark.",
            "Do not sum Python Asset Lock timings and native timings as an end-to-end latency comparison.",
        ],
        "binary_sha256": {name: sha256(BIN / name) for name in ("slas_swap_lock", "curve_keygen")},
        "source_sha256": {path.name: sha256(path) for path in files}, "samples": samples,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(f"wrote {len(samples)} verified lifecycle samples to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
