#!/usr/bin/env python3
"""Verify finalized linked claims on Sepolia and Signet, without broadcasting."""

from __future__ import annotations

import argparse
import hashlib
import json
import resource
import shutil
import time
from pathlib import Path

from check_public_testnet import (
    PreflightError, ReadOnlyRPC, SEPOLIA_GENESIS, SIGNET_GENESIS, TXID,
    read_cookie, sats, testnet_url, verify_sepolia_chain, verify_signet_chain,
)
from prepare_two_ledger_swap import private_input, require_handoff, require_testnet_plan
from public_chain_finality import SIGNET_SETTLEMENT_METHODS, check_signet_inclusion
from run_anvil_oasis_escrow import K, compile_contract
from run_native_handoff import HANDOFF_HEADER_BYTES, HANDOFF_RECORD_BYTES
from signet_swap_intents import FundedLock, uint
from stage_two_ledger_claim import ETH_METHODS, check_deposit, observe_claim


BTC_METHODS = SIGNET_SETTLEMENT_METHODS | {"getblockchaininfo", "getrawtransaction"}


def active_transaction(rpc, txid: str, block: str, minimum: int) -> tuple[dict, dict]:
    inclusion = check_signet_inclusion(rpc, txid, block, minimum)
    if inclusion is None:
        raise PreflightError("Signet transaction is not sufficiently confirmed")
    tx = rpc("getrawtransaction", [txid, True, block])
    if tx["txid"] != txid or tx["blockhash"] != block or tx["in_active_chain"] is not True:
        raise PreflightError("Signet transaction body does not match the active block")
    return inclusion, tx


def verify_bitcoin_claim(rpc, context: dict, witness: bytes, claim_block: str, minimum: int) -> dict:
    uint(minimum, 1, 1000, "Signet confirmation minimum")
    lock = FundedLock(**context["lock"])
    claim, _ = lock.branches()
    if hashlib.sha256(witness).hexdigest() != lock.witness_sha256:
        raise PreflightError("witness does not match the prepared Bitcoin lock")
    original = context["funding"]["funding_inclusion"]
    old_minimum = uint(original["minimum_confirmations"], 1, 1000, "funding confirmation minimum")
    funding, source = active_transaction(rpc, lock.funding_txid, original["block_hash"], old_minimum)
    if funding["block_height"] != original["block_height"]:
        raise PreflightError("funding height changed since Preparation")
    output = source["vout"][lock.funding_vout]
    expected_script = "0020" + hashlib.sha256(claim.witness_script).hexdigest()
    if (output["n"] != lock.funding_vout or sats(output["value"]) != lock.funding_sats
            or output["scriptPubKey"]["hex"] != expected_script):
        raise PreflightError("mined funding output differs from the prepared lock")
    intent = claim.intent()
    spending, tx = active_transaction(rpc, intent["txid"], claim_block, minimum)
    if spending["block_height"] < funding["block_height"] + old_minimum:
        raise PreflightError("claim arrived before the prepared funding depth")
    if len(tx["vin"]) != 1:
        raise PreflightError("unexpected input count in Signet claim")
    stack = tx["vin"][0]["txinwitness"]
    if not isinstance(stack, list) or len(stack) != 4 or stack[1:] != [
        witness.hex(), "01", claim.witness_script.hex()
    ]:
        raise PreflightError("mined Signet witness does not match the finalized Ethereum claim")
    reconstructed = claim.assemble(bytes.fromhex(stack[0]), witness)
    if bytes.fromhex(tx["hex"]) != reconstructed:
        raise PreflightError("mined Signet claim differs from the pre-bound BIP-143 spend")
    if any(rpc("getblockhash", [record["block_height"]]) != record["block_hash"] for record in (funding, spending)):
        raise PreflightError("active Signet chain changed during verification")
    return {
        "funding": funding, "claim": spending, "funding_vout": lock.funding_vout,
        "paid_sats": intent["payout_sats"], "destination_script": intent["destination_script"],
        "witness_sha256": lock.witness_sha256, "bip143_digest": intent["digest"],
    }


def verify_settlement(ethereum, bitcoin, plan: dict, handoff: bytes, eth_fund_txid: str, eth_claim_txid: str,
                      btc_claim_block: str, minimum: int) -> dict:
    require_handoff(plan, handoff)
    deposited, order = check_deposit(ethereum, plan, eth_fund_txid)
    claimed, witness = observe_claim(ethereum, plan, handoff, order, eth_claim_txid)
    btc = verify_bitcoin_claim(bitcoin, plan["preparation"]["bitcoin"], witness, btc_claim_block, minimum)
    return {
        "hprep": plan["hprep"], "native_handoff_sha256": plan["native_handoff_sha256"],
        "ethereum": {
            "funding": deposited, "claim": claimed, "payout_wei": plan["ethereum_funding_call"]["value_wei"],
            "recipient": plan["preparation"]["ethereum"]["recipient"],
        },
        "bitcoin": btc,
        "linked_witness_sha256": hashlib.sha256(witness).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--private-handoff", type=Path, required=True)
    parser.add_argument("--sepolia-rpc-url-file", type=Path, required=True)
    parser.add_argument("--sepolia-funding-txid", required=True)
    parser.add_argument("--sepolia-claim-txid", required=True)
    parser.add_argument("--signet-cookie", type=Path, required=True)
    parser.add_argument("--signet-rpc-port", type=int, default=38332)
    parser.add_argument("--signet-claim-block-hash", required=True)
    parser.add_argument("--min-signet-confirmations", type=int, required=True)
    parser.add_argument("--solc", default="solc")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if (not 1 <= args.signet_rpc_port <= 65535 or not TXID.fullmatch(args.signet_claim_block_hash)
            or args.out.exists() or args.out.is_symlink()):
        parser.error("invalid port, Signet block hash or output path")
    solc = shutil.which(args.solc)
    if not solc:
        parser.error("Solidity compiler not found")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        plan = json.loads(args.plan.read_text())
        eth, _ = require_testnet_plan(plan)
        runtime = compile_contract(solc, runtime=True)
        if not runtime or hashlib.sha256(runtime).hexdigest() != eth["contract_runtime_sha256"]:
            raise PreflightError("settlement plan does not reference the compiled escrow")
        handoff = private_input(args.private_handoff, HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES)
        ethereum = ReadOnlyRPC(testnet_url(args.sepolia_rpc_url_file.read_text().strip()), ETH_METHODS)
        bitcoin = ReadOnlyRPC(f"http://127.0.0.1:{args.signet_rpc_port}", BTC_METHODS,
                              read_cookie(args.signet_cookie))
        verify_sepolia_chain(ethereum)
        now = int(time.time())
        verify_signet_chain(bitcoin, now, 10800)
        evidence = verify_settlement(ethereum, bitcoin, plan, handoff, args.sepolia_funding_txid,
                                     args.sepolia_claim_txid, args.signet_claim_block_hash,
                                     args.min_signet_confirmations)
        report = {
            "schema": "oasis-public-two-ledger-settlement-v1", "verified_at_unix": now,
            "public_testnet": True, "linked_claims_verified": True, "transactions_sent": 0,
            "scope": ("Observed linked claims in this fixture; not a proof of atomicity, "
                      "cross-chain time order, or independent key custody."),
            "sepolia_genesis_hash": SEPOLIA_GENESIS, "signet_genesis_hash": SIGNET_GENESIS, **evidence,
        }
        with args.out.open("x", encoding="utf-8") as out:
            json.dump(report, out, indent=2)
            out.write("\n")
    except PreflightError as error:
        parser.exit(1, f"settlement verification failed: {error}\n")
    except (AssertionError, AttributeError, IndexError, KeyError, OSError, RuntimeError, ValueError, TypeError):
        parser.exit(1, "settlement verification failed: invalid plan, RPC response, or native handoff\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
