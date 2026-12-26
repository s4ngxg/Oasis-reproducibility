"""Read-only settlement checks for a staged Signet/Sepolia swap."""

from __future__ import annotations

import argparse
import json
import re
import time
from collections.abc import Callable
from pathlib import Path

from check_public_testnet import (
    PreflightError, ReadOnlyRPC, SEPOLIA_GENESIS, SIGNET_GENESIS, TXID,
    read_cookie, testnet_url, verify_sepolia_chain, verify_signet_chain,
)


ETH_HASH = re.compile(r"0x[0-9a-f]{64}\Z")
ETH_QUANTITY = re.compile(r"0x(?:0|[1-9a-f][0-9a-f]*)\Z")
SEPOLIA_SETTLEMENT_METHODS = {
    "eth_getBlockByNumber", "eth_getTransactionReceipt",
}
SIGNET_SETTLEMENT_METHODS = {
    "getblock", "getblockcount", "getblockhash",
}


def quantity(value: object) -> int:
    if not isinstance(value, str) or not ETH_QUANTITY.fullmatch(value):
        raise PreflightError("invalid Ethereum RPC quantity")
    return int(value, 16)


def check_sepolia_inclusion(rpc, txid: str) -> dict | None:
    """Return evidence only for a successful receipt in the finalized chain."""
    if not ETH_HASH.fullmatch(txid):
        raise PreflightError("invalid Sepolia transaction hash")
    receipt = rpc("eth_getTransactionReceipt", [txid])
    if receipt is None:
        return None
    if receipt["transactionHash"] != txid or not ETH_HASH.fullmatch(receipt["blockHash"]):
        raise PreflightError("Sepolia receipt does not match the requested transaction")
    height = quantity(receipt["blockNumber"])
    finalized = rpc("eth_getBlockByNumber", ["finalized", False])
    if finalized is None or quantity(finalized["number"]) < height:
        return None
    block = rpc("eth_getBlockByNumber", [hex(height), False])
    if block is None or block["hash"] != receipt["blockHash"]:
        return None
    if (quantity(block["number"]) != height or not isinstance(block["transactions"], list)
            or block["transactions"].count(txid) != 1
            or not ETH_HASH.fullmatch(finalized["hash"])
            or (quantity(finalized["number"]) == height and finalized["hash"] != block["hash"])):
        raise PreflightError("inconsistent Sepolia inclusion data")
    if quantity(receipt["status"]) != 1:
        raise PreflightError("finalized Sepolia transaction reverted")
    return {
        "txid": txid, "block_hash": block["hash"], "block_height": height,
        "block_timestamp": quantity(block["timestamp"]),
        "finalized_block_hash": finalized["hash"], "finalized_height": quantity(finalized["number"]),
    }


def check_signet_inclusion(rpc, txid: str, block_hash: str, min_confirmations: int) -> dict | None:
    """Check an explicit block so no transaction index is needed."""
    if not TXID.fullmatch(txid) or not TXID.fullmatch(block_hash):
        raise PreflightError("invalid Signet transaction or block hash")
    if type(min_confirmations) is not int or min_confirmations < 1:
        raise PreflightError("Signet confirmation minimum must be positive")
    block = rpc("getblock", [block_hash, 1])
    height, reported = block["height"], block["confirmations"]
    if (block["hash"] != block_hash or type(height) is not int or height < 0
            or type(reported) is not int):
        raise PreflightError("inconsistent Signet block data")
    if reported < min_confirmations:
        return None
    tip = rpc("getblockcount", [])
    if type(tip) is not int or tip < 0:
        raise PreflightError("invalid Signet tip height")
    confirmations = min(reported, tip - height + 1)
    if confirmations < min_confirmations or rpc("getblockhash", [height]) != block_hash:
        return None
    if not isinstance(block["tx"], list) or block["tx"].count(txid) != 1:
        raise PreflightError("Signet block does not contain exactly one requested transaction")
    return {
        "txid": txid, "block_hash": block_hash, "block_height": height,
        "confirmations": confirmations, "minimum_confirmations": min_confirmations,
    }


def wait_for_inclusion(check: Callable[[], dict | None], *, timeout_seconds: int,
                       poll_seconds: int) -> dict:
    """Poll a known transaction; never re-submit it on timeout."""
    if (type(timeout_seconds) is not int or type(poll_seconds) is not int
            or not 0 < poll_seconds <= timeout_seconds):
        raise PreflightError("invalid settlement wait interval")
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        evidence = check()
        if evidence is not None:
            return evidence
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(remaining, poll_seconds))
    raise TimeoutError("transaction not sufficiently confirmed before deadline")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sepolia-rpc-url-file", type=Path, required=True)
    parser.add_argument("--sepolia-txid", required=True)
    parser.add_argument("--signet-cookie", type=Path, required=True)
    parser.add_argument("--signet-rpc-port", type=int, default=38332)
    parser.add_argument("--signet-txid", required=True)
    parser.add_argument("--signet-block-hash", required=True)
    parser.add_argument("--min-signet-confirmations", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if (not 1 <= args.signet_rpc_port <= 65535 or args.min_signet_confirmations < 1
            or not ETH_HASH.fullmatch(args.sepolia_txid) or not TXID.fullmatch(args.signet_txid)
            or not TXID.fullmatch(args.signet_block_hash)):
        parser.error("invalid RPC port, confirmation minimum, or transaction/block hash")
    if args.out.exists() or args.out.is_symlink():
        parser.error("output already exists")
    try:
        eth = ReadOnlyRPC(testnet_url(args.sepolia_rpc_url_file.read_text().strip()),
                          SEPOLIA_SETTLEMENT_METHODS | {"eth_chainId"})
        btc = ReadOnlyRPC(f"http://127.0.0.1:{args.signet_rpc_port}",
                          SIGNET_SETTLEMENT_METHODS | {"getblockchaininfo"}, read_cookie(args.signet_cookie))
        now = int(time.time())
        verify_sepolia_chain(eth)
        verify_signet_chain(btc, now, 10800)
        sepolia = check_sepolia_inclusion(eth, args.sepolia_txid)
        signet = check_signet_inclusion(btc, args.signet_txid, args.signet_block_hash,
                                        args.min_signet_confirmations)
        if sepolia is None or signet is None:
            raise PreflightError("at least one transaction has not met its confirmation requirement")
        report = {
            "schema": "oasis-public-testnet-inclusions-v1",
            "checked_at_unix": now, "transactions_sent": 0, "swap_verified": False,
            "scope": "RPC-reported inclusions only, not proof of swap linkage, witness, or payout.",
            "sepolia": {"genesis_hash": SEPOLIA_GENESIS, **sepolia},
            "signet": {"genesis_hash": SIGNET_GENESIS, **signet},
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    except PreflightError as error:
        parser.exit(1, f"testnet inclusion check failed: {error}\n")
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, AttributeError):
        parser.exit(1, "testnet inclusion check failed: malformed input or RPC data, or file access failed\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
