#!/usr/bin/env python3
"""Offline signer for a prepared Signet swap branch; never broadcasts."""

from __future__ import annotations

import argparse
import json
import resource
from pathlib import Path

from check_public_testnet import PreflightError
from prepare_two_ledger_swap import private_input, require_handoff, require_testnet_plan, write_private
from run_anvil_oasis_escrow import K
from run_native_handoff import HANDOFF_HEADER_BYTES, HANDOFF_RECORD_BYTES
from signet_swap_intents import FundedLock, PrivateKey, prepare_refund
from stage_two_ledger_claim import STAGE_SCHEMA


def prepare_claim(plan: dict, handoff: bytes, key: PrivateKey, observation: dict) -> tuple[dict, bytes]:
    require_handoff(plan, handoff)
    lock = FundedLock(**plan["preparation"]["bitcoin"]["lock"])
    claim, _ = lock.branches()
    if (observation["schema"] != STAGE_SCHEMA or observation["stage"] != "observe"
            or observation["hprep"] != plan["hprep"] or observation["signet_claim_intent"] != claim.intent()
            or not observation["sepolia_claim"]):
        raise PreflightError("a matching observed-claim report is required")
    return claim.intent(), claim.sign(key, bytes.fromhex(observation["signet_claim_witness_hex"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("branch", choices=("claim", "refund"))
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--private-handoff", type=Path)
    parser.add_argument("--funded-lock", type=Path, help="original funded-lock JSON for an independent refund")
    parser.add_argument("--private-signing-key", type=Path, required=True,
                        help="32 raw bytes in an owner-only file, dedicated testnet key only")
    parser.add_argument("--observation", type=Path, help="trusted observe-stage report; required for claim")
    parser.add_argument("--out", type=Path, required=True, help="owner-only signed transaction hex")
    args = parser.parse_args()
    claim_args = (args.plan, args.private_handoff, args.observation)
    if args.branch == "claim" and (not all(claim_args) or args.funded_lock):
        parser.error("claim requires plan, private handoff and observation; no funded-lock override")
    if args.branch == "refund" and (not args.funded_lock or any(claim_args)):
        parser.error("refund takes an independently checked funded lock, not a native plan or observation")
    if args.out.exists() or args.out.is_symlink():
        parser.error("output already exists")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        key = PrivateKey(private_input(args.private_signing_key, 32))
        if args.branch == "claim":
            plan = json.loads(args.plan.read_text())
            require_testnet_plan(plan)
            handoff = private_input(args.private_handoff, HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES)
            observation = json.loads(args.observation.read_text())
            intent, wire = prepare_claim(plan, handoff, key, observation)
        else:
            intent, wire = prepare_refund(FundedLock(**json.loads(args.funded_lock.read_text())), key)
        write_private(args.out, (wire.hex() + "\n").encode("ascii"))
    except PreflightError as error:
        parser.exit(1, f"offline spend assembly failed: {error}\n")
    except (AssertionError, AttributeError, KeyError, OSError, RuntimeError, ValueError, TypeError):
        parser.exit(1, "offline spend assembly failed: invalid plan, observation, or private input\n")
    print(f"txid={intent['txid']} wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
