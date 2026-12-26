#!/usr/bin/env python3
"""Run one OASIS fixture on default Signet and Sepolia using dedicated test wallets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import stat
import subprocess
import sys
import time
import urllib.request
from decimal import Decimal
from pathlib import Path


ARTIFACT = Path(__file__).resolve().parents[1]

from assemble_signet_swap_spend import prepare_claim
from check_public_testnet import (
    NoRedirect, PreflightError, ReadOnlyRPC, SEPOLIA_CHAIN_ID, SEPOLIA_METHODS,
    SIGNET_GENESIS, SIGNET_METHODS, check_sepolia, check_signet, read_cookie,
    sats, testnet_url, verify_sepolia_chain, verify_signet_chain,
)
from coincurve import PrivateKey
from eth_account import Account
from eth_utils import to_checksum_address
from prepare_two_ledger_swap import (
    AccountLock, SEPOLIA_PREPARATION_METHODS, SIGNET_CONTEXT_ID,
    admit_account_lock, claim_calldata, prepare, private_input, write_private,
)
from public_chain_finality import SEPOLIA_SETTLEMENT_METHODS, check_sepolia_inclusion
from run_anvil_oasis_escrow import compile_contract
from signet_swap_intents import FundedLock, P2WSH_SWAP_METHODS, SwapTerms, check_funding, prepare_refund
from stage_two_ledger_claim import ETH_METHODS, STAGE_SCHEMA, check_deposit, observe_claim
from verify_two_ledger_swap import BTC_METHODS, verify_settlement


WALLET = "oasis_testnet"
VALUE_WEI = 10**15
LOCK_SATS = 20_000
DEPTH = 2
REFUND_HEADROOM = 12
ETH_HEADROOM = 1_800
POLL = 30
WAIT_SECONDS = 3 * 60 * 60
READINESS_WAIT_SECONDS = 24 * 60 * 60


def log(message):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), message, flush=True)


def save_json(path, data):
    write_private(path, (json.dumps(data, indent=2) + "\n").encode())


def wait(label, check, end=None):
    end = end or time.time() + WAIT_SECONDS
    while time.time() < end:
        try:
            result = check()
        except PreflightError as exc:
            if not str(exc).endswith(": RPC transport or decoding failed"):
                raise
            log(f"Temporary RPC failure while checking {label}; retrying the read only")
            result = None
        if result is not None:
            return result
        time.sleep(POLL)
    raise RuntimeError(f"Timed out waiting for {label}; no new transaction was submitted by the wait")


class Execution:
    def __init__(self, base, run):
        self.base, self.run = base, run
        self.url = testnet_url((base / "sepolia-rpc-url").read_text().strip())
        self.eth = ReadOnlyRPC(self.url, ETH_METHODS | SEPOLIA_METHODS | {"eth_estimateGas"} |
                               SEPOLIA_PREPARATION_METHODS | SEPOLIA_SETTLEMENT_METHODS)
        cookie = read_cookie(base / "bitcoin/signet/.cookie")
        loopback = "http://127.0.0.1:38332"
        self.btc = ReadOnlyRPC(loopback, BTC_METHODS | P2WSH_SWAP_METHODS | SIGNET_METHODS |
                               {"getblockheader"}, cookie)
        self.wallet = ReadOnlyRPC(f"{loopback}/wallet/{WALLET}", SIGNET_METHODS, cookie)
        key = Account.decrypt((base / "ethereum-keystore/escrow-funder").read_text(),
                              (base / "sepolia-keystore.password").read_text().strip())
        self.sender = Account.from_key(key)
        del key

    def btc_cli(self, method, *args, wallet=False):
        argv = [str(self.base / "bitcoin-28.1/bin/bitcoin-cli"), "-signet",
                f"-datadir={self.base / 'bitcoin'}", "-rpcclienttimeout=20", "-stdin"]
        if wallet:
            argv.append(f"-rpcwallet={WALLET}")
        result = subprocess.run([*argv, method], input="".join(f"{arg}\n" for arg in args),
                                text=True, capture_output=True, timeout=25, check=False)
        if result.returncode:
            raise RuntimeError(f"Signet RPC {method} failed; inspect the run state before retrying")
        try:
            return json.loads(result.stdout, parse_float=Decimal)
        except json.JSONDecodeError:
            return result.stdout.strip()

    def ready(self):
        try:
            eth = check_sepolia(self.eth, self.sender.address, 10**16, int(time.time()), 10800)
            btc = check_signet(self.wallet, WALLET, LOCK_SATS + 2000, int(time.time()), 10800)
            chain = self.btc("getblockchaininfo", [])
            if chain["headers"] != chain["blocks"]:
                log(f"Signet sync: {chain['blocks']}/{chain['headers']} blocks")
                return None
            return {"sepolia": eth, "signet": btc}
        except (PreflightError, OSError) as exc:
            info = self.btc("getblockchaininfo", [])
            log(f"Waiting for preflight: {exc}; Signet {info['blocks']}/{info['headers']} blocks")
            return None

    def send_eth(self, label, data, gas, *, to=None, value=0):
        verify_sepolia_chain(self.eth)
        gas_price = max(1_000_000_000, 2 * int(self.eth("eth_gasPrice", []), 16))
        if gas_price > 10_000_000_000:
            raise RuntimeError("Sepolia gas price exceeds the experiment cap")
        nonce = int(self.eth("eth_getTransactionCount", [self.sender.address, "pending"]), 16)
        latest = int(self.eth("eth_getTransactionCount", [self.sender.address, "latest"]), 16)
        if nonce != latest:
            raise RuntimeError("Unexpected pending Sepolia transaction in the dedicated wallet")
        tx = {"chainId": SEPOLIA_CHAIN_ID, "nonce": nonce, "gas": gas, "gasPrice": gas_price,
              "value": value, "data": data}
        if to is not None:
            tx["to"] = to_checksum_address(to)
        signed = self.sender.sign_transaction(tx)
        raw = "0x" + bytes(signed.raw_transaction).hex()
        txid = "0x" + bytes(signed.hash).hex()
        save_json(self.run / f"{label}-signed.json", {"txid": txid, "signed_transaction": raw})
        log(f"Submitting {label}: {txid}")
        request = urllib.request.Request(self.url, data=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [raw],
        }).encode(), headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=15) as response:
            result = json.load(response)
        if result.get("result") != txid or result.get("error"):
            raise RuntimeError(f"Sepolia did not confirm submission of {label}; inspect {txid}")
        return txid

    def estimate_public_call(self, data, cap, *, to=None, value=0):
        verify_sepolia_chain(self.eth)
        payload = {"from": self.sender.address, "value": hex(value),
                   "data": "0x" + data.hex() if isinstance(data, bytes) else data}
        if to is not None:
            payload["to"] = to
        estimate = int(self.eth("eth_estimateGas", [payload]), 16)
        limit = (5 * estimate + 3) // 4
        if not 21_000 <= estimate <= limit <= cap:
            raise RuntimeError("Sepolia estimate exceeds the experiment gas cap")
        return limit

    def send_btc(self, label, raw, txid):
        verify_signet_chain(self.btc, int(time.time()), 10800)
        result = self.btc_cli("testmempoolaccept", json.dumps([raw]))
        if not result or result[0].get("allowed") is not True or result[0]["txid"] != txid:
            raise RuntimeError(f"Signet {label} failed the local mempool check")
        log(f"Submitting {label}: {txid}")
        if self.btc_cli("sendrawtransaction", raw) != txid:
            raise RuntimeError(f"Signet RPC did not confirm submission of {label}")

    def confirmed_output(self, txid, vout, script, amount):
        utxo = self.btc("gettxout", [txid, vout, False])
        if utxo is None or utxo["confirmations"] < DEPTH:
            return None
        if utxo["scriptPubKey"]["hex"] != script or sats(utxo["value"]) != amount:
            raise RuntimeError("Confirmed Signet output does not match the prepared script and amount")
        tip = self.btc("getblockheader", [utxo["bestblock"]])
        return self.btc("getblockhash", [tip["height"] - utxo["confirmations"] + 1])

    def fund_bitcoin(self, terms):
        intent = terms.funding_intent()
        address = self.btc_cli("decodescript", intent["witness_script"])["segwit"]["address"]
        destination = self.btc_cli("validateaddress", address)
        if destination["scriptPubKey"] != intent["funding_script_pubkey"]:
            raise RuntimeError("Signet destination does not encode the prepared hashlock")
        psbt = self.btc_cli("walletcreatefundedpsbt", "[]", json.dumps([{address: "0.00020000"}]),
                            0, '{"fee_rate":2,"replaceable":false}', wallet=True)
        signed = self.btc_cli("walletprocesspsbt", psbt["psbt"], wallet=True)
        finalized = self.btc_cli("finalizepsbt", signed["psbt"])
        if not finalized["complete"]:
            raise RuntimeError("Incomplete Signet funding signature")
        raw = finalized["hex"]
        decoded = self.btc_cli("decoderawtransaction", raw)
        vout, = [row["n"] for row in decoded["vout"] if
                 row["scriptPubKey"]["hex"] == intent["funding_script_pubkey"] and sats(row["value"]) == LOCK_SATS]
        lock = FundedLock(**intent["terms"], funding_txid=decoded["txid"], funding_vout=vout)
        save_json(self.run / "signet-funded-lock.json", {**intent["terms"], "funding_txid": decoded["txid"], "funding_vout": vout})
        write_private(self.run / "signet-funding.hex", raw.encode() + b"\n")
        return lock, raw

    def initial_setup(self):
        preflight = wait("network readiness and test funds", self.ready,
                         end=time.time() + READINESS_WAIT_SECONDS)
        save_json(self.run / "preflight.json", preflight)
        log("Preflight passed for both public testnets; preparing one swap")
        witness, claim_key, refund_key = (PrivateKey() for _ in range(3))
        recipient = Account.create()
        write_private(self.run / "witness.bin", witness.secret)
        write_private(self.run / "signet-claim-key.bin", claim_key.secret)
        write_private(self.run / "signet-refund-key.bin", refund_key.secret)
        write_private(self.run / "sepolia-recipient-key.bin", bytes(recipient.key))
        terms = SwapTerms(LOCK_SATS, hashlib.sha256(witness.secret).hexdigest(),
                          claim_key.public_key.format().hex(), refund_key.public_key.format().hex(),
                          preflight["signet"]["tip_height"] + 72, 1000, 1000)
        lock, raw = self.fund_bitcoin(terms)
        _, refund_raw = prepare_refund(lock, refund_key)
        write_private(self.run / "signet-refund.hex", refund_raw.hex().encode() + b"\n")
        return lock, raw, witness.secret, claim_key, recipient.address

    def existing_lock_after_failed_deploy(self, creation):
        verify_sepolia_chain(self.eth)
        prior = json.loads((self.run / "sepolia-deploy-signed.json").read_text())["txid"]
        tx = self.eth("eth_getTransactionByHash", [prior])
        if (not tx or tx["from"].lower() != self.sender.address.lower() or tx["to"] is not None
                or tx["input"] != "0x" + creation.hex() or int(tx["value"], 16) != 0):
            raise RuntimeError("Existing run does not contain this wallet's escrow deployment")
        try:
            check_sepolia_inclusion(self.eth, prior)
        except PreflightError as exc:
            if str(exc) != "finalized Sepolia transaction reverted":
                raise
        else:
            raise RuntimeError("Only a finalized failed deployment can use this recovery path")

        verify_signet_chain(self.btc, int(time.time()), 10800)
        lock = FundedLock(**json.loads((self.run / "signet-funded-lock.json").read_text()))
        witness = private_input(self.run / "witness.bin", 32)
        claim_key = PrivateKey(private_input(self.run / "signet-claim-key.bin", 32))
        refund_key = PrivateKey(private_input(self.run / "signet-refund-key.bin", 32))
        recipient = Account.from_key(private_input(self.run / "sepolia-recipient-key.bin", 32))
        if (lock.funding_sats != LOCK_SATS or hashlib.sha256(witness).hexdigest() != lock.witness_sha256
                or claim_key.public_key.format().hex() != lock.claim_public_key
                or refund_key.public_key.format().hex() != lock.refund_public_key):
            raise RuntimeError("Saved recovery keys do not match this Signet lock")
        funding = self.confirmed_output(lock.funding_txid, lock.funding_vout,
                                        lock.funding_intent()["funding_script_pubkey"], lock.funding_sats)
        if funding is None:
            raise RuntimeError("Existing Signet funding is not confirmed and unspent")
        check_funding(self.btc, lock, funding, confirmations=DEPTH,
                      refund_headroom_blocks=REFUND_HEADROOM)
        log(f"Reusing the existing Signet lock {lock.funding_txid}:{lock.funding_vout}")
        return lock, witness, claim_key, recipient.address

    def execute(self, evidence_dir, solc, retry_deploy=False):
        creation = compile_contract(solc)
        runtime = compile_contract(solc, runtime=True)
        log(f"Escrow bytecode checked; runtime SHA-256={hashlib.sha256(runtime).hexdigest()}")
        target = evidence_dir / f"public-testnet-settlement-{self.run.name}.json"
        if target.exists():
            raise RuntimeError("A settlement report already exists for this run")
        if retry_deploy:
            lock, witness, claim_key, recipient = self.existing_lock_after_failed_deploy(creation)
            label = "sepolia-deploy-retry"
        else:
            lock, raw, witness, claim_key, recipient = self.initial_setup()
            label = "sepolia-deploy"
        gas = self.estimate_public_call(creation, 8_000_000)
        log(f"Sepolia deployment gas limit: {gas}")
        deploy = self.send_eth(label, creation, gas)

        deployed = wait("Sepolia deployment finality", lambda: check_sepolia_inclusion(self.eth, deploy))
        contract = self.eth("eth_getTransactionReceipt", [deploy])["contractAddress"]
        log(f"Sepolia escrow finalized at {contract}")
        if not retry_deploy:
            self.send_btc("signet-funding", raw, lock.funding_txid)
        funding_block = wait("Signet funding confirmation", lambda: self.confirmed_output(
            lock.funding_txid, lock.funding_vout, lock.funding_intent()["funding_script_pubkey"], LOCK_SATS))
        funding, _, _ = check_funding(self.btc, lock, funding_block, confirmations=DEPTH,
                                      refund_headroom_blocks=REFUND_HEADROOM)
        ethereum_deadline = int(time.time()) + 3 * 60 * 60
        cfg = AccountLock(contract, self.sender.address, recipient, VALUE_WEI, ethereum_deadline)
        eth_ctx = admit_account_lock(self.eth, SEPOLIA_CHAIN_ID, cfg, runtime, int(time.time()), ETH_HEADROOM)
        plan, handoff = prepare(eth_ctx, funding, lock, witness,
                                bitcoin_context_id=SIGNET_CONTEXT_ID, bitcoin_genesis=SIGNET_GENESIS)
        save_json(self.run / "plan.json", plan)
        write_private(self.run / "handoff.bin", handoff)
        data = plan["ethereum_funding_call"]
        gas = self.estimate_public_call(data["input"], 2_000_000, to=contract, value=VALUE_WEI)
        eth_fund = self.send_eth("sepolia-funding", data["input"], gas, to=contract, value=VALUE_WEI)
        wait("Sepolia funding finality", lambda: check_sepolia_inclusion(self.eth, eth_fund),
             end=ethereum_deadline - ETH_HEADROOM)
        deposit, order = check_deposit(self.eth, plan, eth_fund)
        check_funding(self.btc, lock, funding_block, confirmations=DEPTH,
                      refund_headroom_blocks=REFUND_HEADROOM)
        if max(int(time.time()), int(self.eth("eth_getBlockByNumber", ["latest", False])["timestamp"], 16)) >= ethereum_deadline - ETH_HEADROOM:
            raise RuntimeError("Insufficient Ethereum claim headroom; no claim was sent")
        # Do not disclose claim calldata to an estimator before broadcasting it.
        eth_claim = self.send_eth("sepolia-claim", claim_calldata(plan, handoff, witness), 1_500_000, to=contract)
        wait("Sepolia claim finality", lambda: check_sepolia_inclusion(self.eth, eth_claim))
        included, extracted = observe_claim(self.eth, plan, handoff, order, eth_claim)
        check_funding(self.btc, lock, funding_block, confirmations=DEPTH,
                      refund_headroom_blocks=REFUND_HEADROOM)
        intent, claim_raw = prepare_claim(plan, handoff, claim_key, {
            "schema": STAGE_SCHEMA, "stage": "observe", "hprep": plan["hprep"],
            "transactions_sent": 0, "sepolia_funding": deposit, "sepolia_claim": included,
            "signet_funding": funding, "signet_claim_intent": plan["ordered_intents"][1],
            "signet_claim_witness_hex": extracted.hex(),
        })
        btc_claim = intent["txid"]
        write_private(self.run / "signet-claim.hex", claim_raw.hex().encode() + b"\n")
        self.send_btc("signet-claim", claim_raw.hex(), btc_claim)
        claim_block = wait("Signet claim confirmation", lambda: self.confirmed_output(
            btc_claim, 0, intent["destination_script"], intent["payout_sats"]))
        settlement = verify_settlement(self.eth, self.btc, plan, handoff, eth_fund, eth_claim, claim_block, DEPTH)
        report = {"schema": "oasis-public-two-ledger-settlement-v1", "public_testnet": True,
                  "linked_claims_verified": True, "sepolia_deployment": deployed, "sepolia_escrow": contract,
                  "verified_at_unix": int(time.time()),
                  "native_binary_sha256": plan["native_binary_sha256"],
                  "scope": "One native Pre-swap fixture with a Signet P2WSH hashlock; no global atomicity proof.",
                  **settlement}
        with target.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
        log(f"Verified linked public-testnet settlement: {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--solc", required=True)
    resume = parser.add_mutually_exclusive_group()
    resume.add_argument("--resume-empty", action="store_true",
                        help="reuse an owner-only directory if no run state was written")
    resume.add_argument("--retry-failed-deploy", action="store_true",
                        help="manually retry a finalized failed deploy with the existing Signet lock")
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    base = (Path.home() / ".local/share/oasis-public-testnet").resolve(strict=True)
    run = args.run.absolute()
    if run.parent != base or run.is_symlink():
        parser.error(f"run directory must be a new direct child of {base}")
    if args.retry_failed_deploy:
        metadata = run.lstat()
        if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
                or metadata.st_mode & 0o077 or any((run / name).exists() for name in (
                    "sepolia-deploy-retry-signed.json", "plan.json", "sepolia-funding-signed.json",
                    "sepolia-claim-signed.json", "signet-claim.hex"))):
            parser.error("unsafe or already advanced run directory; inspect it manually")
    else:
        create_run_dir(run, args.resume_empty, parser)
    Execution(base, run).execute(ARTIFACT / "results", args.solc, args.retry_failed_deploy)


def create_run_dir(run, resume_empty, parser):
    try:
        run.mkdir(mode=0o700)
    except FileExistsError:
        metadata = run.lstat()
        if (not resume_empty or not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077 or any(run.iterdir())):
            parser.error("existing run directory is not an empty owner-only directory; inspect it manually")


if __name__ == "__main__":
    main()
