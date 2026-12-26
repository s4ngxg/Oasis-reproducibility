#!/usr/bin/env python3
"""Read-only admission checks before a Signet/Sepolia experiment."""

from __future__ import annotations

import argparse
import base64
import json
import re
import time
import urllib.request
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit


# Geth v1.15.11 params/config.go and Bitcoin Core v28.1 kernel/chainparams.cpp.
SEPOLIA_CHAIN_ID = 11155111
SEPOLIA_GENESIS = "0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9"
SIGNET_GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
# Default Signet AssumeUTXO checkpoint. A custom Signet may share the genesis.
SIGNET_CHECKPOINT_HEIGHT = 160_000
SIGNET_CHECKPOINT_HASH = "0000003ca3c99aff040f2563c2ad8f8ec88bd0fd6b8f0895cfaf1ef90353a62c"
ETH_ADDRESS = re.compile(r"0x[0-9A-Fa-f]{40}\Z")
TXID = re.compile(r"[0-9a-f]{64}\Z")
DEVELOPMENT_SIGNERS = {"0x" + "0" * 40, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"}
SEPOLIA_METHODS = {"eth_chainId", "eth_getBlockByNumber", "eth_getBalance", "eth_getCode"}
SIGNET_METHODS = {"getblockchaininfo", "getblockhash", "getwalletinfo", "listunspent"}


class PreflightError(ValueError):
    """A diagnostic safe to print without displaying RPC inputs or replies."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class ReadOnlyRPC:
    def __init__(self, url: str, methods: set[str], cookie: bytes | None = None):
        self.url = url
        self.methods = methods
        self.headers = {"Content-Type": "application/json"}
        if cookie:
            self.headers["Authorization"] = "Basic " + base64.b64encode(cookie).decode("ascii")
        # In particular, never forward a local Signet wallet cookie through a proxy.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def __call__(self, method: str, params: list):
        if method not in self.methods:
            raise PreflightError("method not in read-only allowlist")
        request = urllib.request.Request(
            self.url, method="POST", headers=self.headers, data=json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
            }).encode("ascii"),
        )
        try:
            with self.opener.open(request, timeout=8) as reply:
                payload = json.load(reply, parse_float=Decimal)
        except (OSError, ValueError):
            # Provider URLs and error bodies may contain credentials.
            raise PreflightError(f"{method}: RPC transport or decoding failed") from None
        if not isinstance(payload, dict) or payload.get("id") != 1 or "result" not in payload or payload.get("error"):
            raise PreflightError(f"{method}: RPC returned an error or invalid response")
        return payload["result"]


def testnet_url(value: str) -> str:
    url = urlsplit(value)
    if (not url.hostname or url.username is not None or url.password is not None
            or url.fragment or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)
            or (url.port is not None and url.port == 0)
            or (url.scheme != "https"
                and not (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")))):
        raise PreflightError("Sepolia RPC requires HTTPS or an HTTP loopback endpoint without URL userinfo")
    return value


def recent_block(block_time: int, now: int, max_age: int) -> bool:
    return type(block_time) is int and now - max_age <= block_time <= now + 120


def verify_sepolia_chain(rpc) -> None:
    if int(rpc("eth_chainId", []), 16) != SEPOLIA_CHAIN_ID:
        raise PreflightError("Ethereum RPC is not Sepolia")
    genesis = rpc("eth_getBlockByNumber", ["0x0", False])
    if genesis["hash"] != SEPOLIA_GENESIS or int(genesis["number"], 16) != 0:
        raise PreflightError("unexpected Sepolia genesis block")


def check_sepolia(rpc, funder: str, min_wei: int, now: int, max_age: int) -> dict:
    if not ETH_ADDRESS.fullmatch(funder) or funder.lower() in DEVELOPMENT_SIGNERS:
        raise PreflightError("use a dedicated Sepolia funding address, not the zero address or default Anvil signer")
    verify_sepolia_chain(rpc)
    finalized = rpc("eth_getBlockByNumber", ["finalized", False])
    if not finalized or not recent_block(int(finalized["timestamp"], 16), now, max_age):
        raise PreflightError("Sepolia finalized block is missing or stale")
    block = finalized["number"]
    if not re.fullmatch(r"0x[1-9a-f][0-9a-f]*", block) or not re.fullmatch(r"0x[0-9a-f]{64}", finalized["hash"]):
        raise PreflightError("invalid Sepolia finalized block")
    if rpc("eth_getCode", [funder, block]) != "0x":
        raise PreflightError("Sepolia funder must be an ordinary signing account")
    balance = int(rpc("eth_getBalance", [funder, block]), 16)
    if balance < min_wei:
        raise PreflightError("Sepolia finalized balance is below the requested minimum")
    if rpc("eth_getBlockByNumber", [block, False])["hash"] != finalized["hash"]:
        raise PreflightError("Sepolia block changed while checking funding")
    return {
        "chain_id": SEPOLIA_CHAIN_ID, "genesis_hash": SEPOLIA_GENESIS,
        "funding_address": funder.lower(), "minimum_wei": min_wei, "finalized_balance_wei": balance,
        "finalized_height": int(block, 16), "finalized_block_hash": finalized["hash"],
    }


def sats(value):
    if type(value) not in (Decimal, int):
        raise PreflightError("invalid Signet amount")
    scaled = Decimal(value) * 100_000_000
    if not scaled.is_finite() or not 0 < scaled <= 21_000_000 * 100_000_000 or scaled % 1:
        raise PreflightError("invalid Signet satoshi value")
    return int(scaled)


def verify_signet_chain(rpc, now: int, max_age: int) -> dict:
    chain = rpc("getblockchaininfo", [])
    if (chain["chain"] != "signet" or chain["initialblockdownload"] is not False
            or type(chain["blocks"]) is not int or chain["blocks"] < SIGNET_CHECKPOINT_HEIGHT
            or not recent_block(chain["time"], now, max_age) or not TXID.fullmatch(chain["bestblockhash"])):
        raise PreflightError("Bitcoin RPC must be a synchronized default Signet node with a recent tip")
    if (rpc("getblockhash", [0]) != SIGNET_GENESIS
            or rpc("getblockhash", [SIGNET_CHECKPOINT_HEIGHT]) != SIGNET_CHECKPOINT_HASH):
        raise PreflightError("unexpected Signet genesis or checkpoint")
    return chain


def check_signet(rpc, wallet: str, min_sats: int, now: int, max_age: int) -> dict:
    chain = verify_signet_chain(rpc, now, max_age)
    wallet_info = rpc("getwalletinfo", [])
    if (wallet_info["walletname"] != wallet or wallet_info.get("scanning") is not False
            or wallet_info.get("private_keys_enabled") is not True):
        raise PreflightError("Signet requires a loaded, synchronized test wallet with signing enabled")
    candidates = rpc("listunspent", [1, 9_999_999, [], False])
    amounts = {}
    for utxo in candidates:
        if (utxo.get("safe") is not True or utxo.get("spendable") is not True
                or utxo.get("solvable") is not True or utxo.get("confirmations", 0) < 1):
            continue
        txid, vout = utxo["txid"], utxo["vout"]
        if not isinstance(txid, str) or not TXID.fullmatch(txid) or type(vout) is not int or vout < 0:
            raise PreflightError("invalid Signet outpoint")
        if (txid, vout) in amounts:
            raise PreflightError("duplicate Signet outpoint")
        amounts[txid, vout] = sats(utxo["amount"])
    balance = sum(amounts.values())
    if balance < min_sats:
        raise PreflightError("Signet confirmed spendable balance is below the requested minimum")
    return {
        "network": "signet", "genesis_hash": SIGNET_GENESIS,
        "checkpoint_height": SIGNET_CHECKPOINT_HEIGHT, "checkpoint_hash": SIGNET_CHECKPOINT_HASH,
        "tip_height": chain["blocks"], "tip_hash": chain["bestblockhash"],
        "confirmed_spendable_utxo_count": len(amounts), "confirmed_spendable_sats": balance,
        "minimum_sats": min_sats,
    }


def read_cookie(path: Path) -> bytes:
    cookie = path.read_bytes().strip()
    if not cookie or b":" not in cookie:
        raise PreflightError("invalid Signet Bitcoin Core RPC cookie")
    return cookie


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sepolia-rpc-url-file", type=Path, required=True)
    parser.add_argument("--sepolia-funder", required=True)
    parser.add_argument("--min-sepolia-wei", type=int, required=True)
    parser.add_argument("--signet-cookie", type=Path, required=True)
    parser.add_argument("--signet-rpc-port", type=int, default=38332)
    parser.add_argument("--signet-wallet", required=True)
    parser.add_argument("--min-signet-sats", type=int, required=True)
    parser.add_argument("--max-tip-age-seconds", type=int, default=10800)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if (not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.signet_wallet)
            or not 1 <= args.signet_rpc_port <= 65535 or args.min_sepolia_wei <= 0
            or args.min_signet_sats <= 0 or args.max_tip_age_seconds <= 0):
        parser.error("invalid wallet name, port, funding minimum, or tip age")
    if args.out.exists() or args.out.is_symlink():
        parser.error("output already exists")
    try:
        sepolia = ReadOnlyRPC(testnet_url(args.sepolia_rpc_url_file.read_text().strip()), SEPOLIA_METHODS)
        signet = ReadOnlyRPC(f"http://127.0.0.1:{args.signet_rpc_port}/wallet/{args.signet_wallet}",
                             SIGNET_METHODS, read_cookie(args.signet_cookie))
        now = int(time.time())
        report = {
            "schema": "oasis-public-testnet-preflight-v1",
            "checked_at_unix": now, "transactions_sent": 0, "public_swap_executed": False,
            "scope": ("RPC-reported network identity, tip, and balances only; "
                      "not proof of key custody, a fee estimate, or swap evidence."),
            "sepolia": check_sepolia(sepolia, args.sepolia_funder, args.min_sepolia_wei,
                                     now, args.max_tip_age_seconds),
            "signet": check_signet(signet, args.signet_wallet, args.min_signet_sats,
                                   now, args.max_tip_age_seconds),
        }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    except PreflightError as error:
        parser.exit(1, f"testnet preflight failed: {error}\n")
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, AttributeError):
        parser.exit(1, "testnet preflight failed: malformed input or RPC data, or file access failed\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
