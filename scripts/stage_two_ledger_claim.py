#!/usr/bin/env python3
"""Prepare claim calldata or extract a mined claim's Bitcoin witness; never broadcast."""

from __future__ import annotations

import argparse
import hashlib
import json
import resource
import time
from pathlib import Path

from check_public_testnet import (
    PreflightError, ReadOnlyRPC, SEPOLIA_CHAIN_ID, read_cookie, testnet_url,
    verify_sepolia_chain, verify_signet_chain,
)
from prepare_two_ledger_swap import (
    claim_calldata, extract_linked_witness, private_input, require_handoff, require_testnet_plan, write_private,
)
from public_chain_finality import ETH_HASH, SEPOLIA_SETTLEMENT_METHODS, check_sepolia_inclusion, quantity
from run_anvil_oasis_escrow import K
from run_native_handoff import HANDOFF_HEADER_BYTES, HANDOFF_RECORD_BYTES
from signet_swap_intents import FundedLock, P2WSH_SWAP_METHODS, check_funding, uint


ETH_METHODS = SEPOLIA_SETTLEMENT_METHODS | {"eth_chainId", "eth_getCode", "eth_getTransactionByHash"}
STAGE_SCHEMA = "oasis-two-ledger-staged-claim-v1"


def finalized_transaction(rpc, txid: str) -> tuple[dict, dict]:
    inclusion = check_sepolia_inclusion(rpc, txid)
    if inclusion is None:
        raise PreflightError("transaction is not finalized")
    tx = rpc("eth_getTransactionByHash", [txid])
    if (not tx or tx["hash"] != txid or tx["blockHash"] != inclusion["block_hash"]
            or quantity(tx["blockNumber"]) != inclusion["block_height"]):
        raise PreflightError("transaction body does not match finalized receipt")
    return tx, inclusion


def check_deposit(rpc, plan: dict, funding_txid: str) -> tuple[dict, tuple[int, int]]:
    expected = plan["ethereum_funding_call"]
    ctx = plan["preparation"]["ethereum"]
    tx, included = finalized_transaction(rpc, funding_txid)
    if (tx["from"].lower() != expected["from"].lower() or tx["to"].lower() != expected["to"].lower()
            or tx["input"] != expected["input"] or quantity(tx["value"]) != expected["value_wei"]
            or included["block_timestamp"] >= ctx["deadline_unix"]):
        raise PreflightError("finalized funding transaction differs from the prepared lock")
    code = rpc("eth_getCode", [ctx["contract"], hex(included["finalized_height"])])
    if (not code.startswith("0x") or
            hashlib.sha256(bytes.fromhex(code[2:])).hexdigest() != ctx["contract_runtime_sha256"]):
        raise PreflightError("escrow runtime changed after Preparation")
    if rpc("eth_getBlockByNumber", [hex(included["finalized_height"]), False])["hash"] != included["finalized_block_hash"]:
        raise PreflightError("finalized block changed while checking escrow state")
    return included, (included["block_height"], quantity(tx["transactionIndex"]))


def observe_claim(rpc, plan: dict, handoff: bytes, funding_order: tuple[int, int], txid: str) -> tuple[dict, bytes]:
    tx, included = finalized_transaction(rpc, txid)
    ctx = plan["preparation"]["ethereum"]
    if (tx["to"].lower() != ctx["contract"].lower() or quantity(tx["value"]) != 0
            or not tx["input"].startswith("0x")
            or (included["block_height"], quantity(tx["transactionIndex"])) <= funding_order
            or included["block_timestamp"] >= ctx["deadline_unix"]):
        raise PreflightError("finalized claim does not follow the prepared escrow funding")
    witness = extract_linked_witness(plan, handoff, bytes.fromhex(tx["input"][2:]))
    return included, witness


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("release", "observe"))
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--private-handoff", type=Path, required=True)
    parser.add_argument("--private-witness", type=Path)
    parser.add_argument("--sepolia-rpc-url-file", type=Path, required=True)
    parser.add_argument("--sepolia-funding-txid", required=True)
    parser.add_argument("--sepolia-claim-txid")
    parser.add_argument("--signet-cookie", type=Path, required=True)
    parser.add_argument("--signet-rpc-port", type=int, default=38332)
    parser.add_argument("--min-signet-confirmations", type=int, required=True)
    parser.add_argument("--min-refund-headroom-blocks", type=int, required=True)
    parser.add_argument("--min-sepolia-headroom-seconds", type=int)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if (not 1 <= args.signet_rpc_port <= 65535 or args.out.exists() or args.out.is_symlink()
            or not ETH_HASH.fullmatch(args.sepolia_funding_txid)):
        parser.error("invalid port, funding transaction hash or output path")
    if args.stage == "release":
        if args.private_witness is None or args.min_sepolia_headroom_seconds is None or args.sepolia_claim_txid:
            parser.error("release requires the private witness and Sepolia headroom, not a claim transaction")
    elif (not args.sepolia_claim_txid or not ETH_HASH.fullmatch(args.sepolia_claim_txid)
          or args.private_witness is not None or args.min_sepolia_headroom_seconds is not None):
        parser.error("observe requires a claim transaction, not a private witness or Sepolia headroom")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        plan = json.loads(args.plan.read_text())
        handoff = private_input(args.private_handoff, HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES)
        require_handoff(plan, handoff)
        ctx, btc = require_testnet_plan(plan)
        ethereum = ReadOnlyRPC(testnet_url(args.sepolia_rpc_url_file.read_text().strip()), ETH_METHODS)
        bitcoin = ReadOnlyRPC(f"http://127.0.0.1:{args.signet_rpc_port}", P2WSH_SWAP_METHODS,
                              read_cookie(args.signet_cookie))
        now = int(time.time())
        verify_sepolia_chain(ethereum)
        verify_signet_chain(bitcoin, now, 10800)
        funding, _claim, _refund = check_funding(
            bitcoin, FundedLock(**btc["lock"]), btc["funding"]["funding_inclusion"]["block_hash"],
            confirmations=args.min_signet_confirmations, refund_headroom_blocks=args.min_refund_headroom_blocks,
        )
        deposit, deposit_order = check_deposit(ethereum, plan, args.sepolia_funding_txid)
        report = {
            "schema": STAGE_SCHEMA, "stage": args.stage, "transactions_sent": 0,
            "hprep": plan["hprep"], "sepolia_funding": deposit, "signet_funding": funding,
        }
        if args.stage == "release":
            headroom = uint(args.min_sepolia_headroom_seconds, 1, 604800, "Sepolia headroom")
            latest = ethereum("eth_getBlockByNumber", ["latest", False])
            if ctx["deadline_unix"] - max(now, quantity(latest["timestamp"])) < headroom:
                raise PreflightError("insufficient Sepolia claim headroom")
            witness = private_input(args.private_witness, 32)
            report["sepolia_claim_call"] = {
                "chain_id": SEPOLIA_CHAIN_ID, "to": ctx["contract"], "value_wei": 0,
                "input": "0x" + claim_calldata(plan, handoff, witness).hex(),
            }
        else:
            included, witness = observe_claim(ethereum, plan, handoff, deposit_order, args.sepolia_claim_txid)
            report.update(sepolia_claim=included, signet_claim_intent=plan["ordered_intents"][1],
                          signet_claim_witness_hex=witness.hex())
        # Release calldata reveals the preimage in combination with the private handoff.
        write_private(args.out, (json.dumps(report, indent=2) + "\n").encode("ascii"))
    except PreflightError as error:
        parser.exit(1, f"staged claim failed: {error}\n")
    except (AssertionError, AttributeError, KeyError, OSError, RuntimeError, ValueError, TypeError):
        parser.exit(1, "staged claim failed: invalid configuration, RPC data, or native handoff\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
