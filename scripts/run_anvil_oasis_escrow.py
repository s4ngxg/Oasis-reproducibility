#!/usr/bin/env python3
"""Exercise a funded native-signature claim and timeout refund on local Anvil."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import resource
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from coincurve import PrivateKey, PublicKey
from eth_abi import decode, encode
from eth_account import Account
from eth_account._utils.legacy_transactions import serializable_unsigned_transaction_from_dict
from eth_utils import keccak, to_checksum_address

from run_anvil_e2e import ANVIL_PRIVATE_KEY, CHAIN_ID, free_port, rpc, sha256_file, wait_for_rpc
from run_native_handoff import (
    CHALLENGE_OFFSET, HANDOFF_HEADER_BYTES, HANDOFF_RECORD_BYTES, JOINT_KEY_OFFSET,
    REGISTRY_HEADER_BYTES, REGISTRY_RECORD_BYTES, ROOT, SCALAR_OFFSET, STATEMENT_OFFSET,
    TPC, _run_pair, crypto_tool, memory_file,
    prepared_pair,
)
from preparation_context import PreparationFixture, account_like_digest
from bitcoin_regtest import BitcoinRegtest, REGTEST_CONTEXT_ID, regtest
from verify_independent_oracle import GROUP_ORDER as ORDER, decode_compressed


N = 3
K = 2 * N - 1
MODE = "batch-joint-presigning-batch-verification"
CONTRACT = ROOT / "tools" / "OasisAnvilEscrow.sol"
FUND = "fund(bytes32,address,uint64,bytes32,uint256,uint8)"
CLAIM = "claim(bytes32,uint256,uint256,uint256,uint256)"
REFUND = "refund(bytes32)"
CLAIM_TYPES = ("bytes32", "uint256", "uint256", "uint256", "uint256")


def calldata(signature: str, values: tuple) -> bytes:
    types = signature.partition("(")[2][:-1].split(",")
    return keccak(text=signature)[:4] + encode(types, values)


def compile_contract(solc: str, *, runtime: bool = False) -> bytes:
    bytecode_kind = "deployedBytecode" if runtime else "bytecode"
    request = {
        "language": "Solidity",
        "sources": {CONTRACT.name: {"content": CONTRACT.read_text(encoding="utf-8")}},
        "settings": {
            "optimizer": {"enabled": True}, "evmVersion": "paris",
            "outputSelection": {"*": {"*": [f"evm.{bytecode_kind}.object"]}},
        },
    }
    result = subprocess.run(
        [solc, "--standard-json"], input=json.dumps(request),
        capture_output=True, text=True, check=True, timeout=30,
    )
    lines = [line for line in result.stdout.splitlines() if not line.startswith(">>>")]
    payload = json.loads("\n".join(lines))
    errors = [record["formattedMessage"] for record in payload.get("errors", [])
              if record["severity"] == "error"]
    if errors:
        raise ValueError("Solidity compilation failed:\n" + "\n".join(errors))
    return bytes.fromhex(
        payload["contracts"][CONTRACT.name]["OasisAnvilEscrow"]["evm"][bytecode_kind]["object"]
    )


class LocalChain:
    def __init__(self, url: str):
        self.url = url
        self.sender = Account.from_key(ANVIL_PRIVATE_KEY).address
        if int(rpc(url, "eth_chainId", []), 16) != CHAIN_ID:
            raise ValueError("unexpected local chain ID")

    def nonce(self) -> int:
        return int(rpc(self.url, "eth_getTransactionCount", [self.sender, "latest"]), 16)

    def price(self) -> int:
        return int(rpc(self.url, "eth_gasPrice", []), 16)

    def balance(self, address: str) -> int:
        return int(rpc(self.url, "eth_getBalance", [address, "latest"]), 16)

    def send(self, recipient: str | None, data: bytes, value: int = 0) -> dict:
        transaction = {
            "chainId": CHAIN_ID, "nonce": self.nonce(), "gasPrice": self.price(),
            "gas": 2_000_000, "value": value, "data": data,
        }
        if recipient is not None:
            transaction["to"] = recipient
        signed = Account.sign_transaction(transaction, ANVIL_PRIVATE_KEY)
        raw = signed.raw_transaction if hasattr(signed, "raw_transaction") else signed.rawTransaction
        txid = rpc(self.url, "eth_sendRawTransaction", ["0x" + raw.hex()])
        until = time.monotonic() + 10
        while time.monotonic() < until:
            receipt = rpc(self.url, "eth_getTransactionReceipt", [txid])
            if receipt is not None:
                if int(receipt["status"], 16) != 1 or receipt["transactionHash"] != txid:
                    raise AssertionError(f"local transaction did not succeed: {txid}")
                return receipt
            time.sleep(0.05)
        raise TimeoutError(f"no local transaction receipt: {txid}")

    def reject(self, contract: str, data: bytes, reason: str) -> None:
        try:
            rpc(self.url, "eth_call", [
                {"from": self.sender, "to": contract, "data": "0x" + data.hex()}, "latest"
            ])
        except RuntimeError as error:
            if reason not in str(error):
                raise AssertionError(f"expected EVM revert: {reason}") from error
        else:
            raise AssertionError(f"the EVM did not reject: {reason}")


def eip155_intent(*, chain_id: int, sender: str, contract: str, recipient: str, lock_id: bytes,
                  deadline: int, value: int, hprep: bytes, nonce: int, price: int) -> dict:
    # The intent cannot contain the proof that will later authorize it.
    data = calldata("settleIntent(bytes32,address,uint64,uint256,bytes32)",
                    (lock_id, recipient, deadline, value, hprep))
    transaction = {
        "chainId": chain_id, "nonce": nonce, "gasPrice": price, "gas": 100_000,
        "to": contract, "value": 0, "data": data,
    }
    digest = account_like_digest(
        chain_id=chain_id, nonce=nonce, gas_price=price, gas_limit=transaction["gas"],
        sender=bytes.fromhex(sender[2:]), recipient=bytes.fromhex(contract[2:]),
        value=0, data=data,
    )
    if serializable_unsigned_transaction_from_dict(transaction).hash() != digest:
        raise AssertionError("independent EIP-155 encoder does not match")
    return {**transaction, "data": "0x" + data.hex(), "digest": digest.hex(),
            "digest_kind": "eip155-signing-intent"}


def point(scalar: int) -> PublicKey:
    return PrivateKey.from_int(scalar).public_key


def relic_point(encoded: bytes) -> PublicKey:
    """Convert the pinned RELIC point format to a libsecp256k1 point."""
    decoded = decode_compressed(encoded)
    return PublicKey.from_point(decoded.x, decoded.y)


def proof(handoff: bytes, ordinal: int, witness: bytes, digest: bytes) -> tuple:
    offset = HANDOFF_HEADER_BYTES + ordinal * HANDOFF_RECORD_BYTES
    record = handoff[offset:offset + HANDOFF_RECORD_BYTES]
    statement = record[STATEMENT_OFFSET:JOINT_KEY_OFFSET]
    if (record[:32] != digest or
            point(int.from_bytes(witness, "big")).point() != relic_point(statement).point()):
        raise AssertionError("handoff digest or adaptor statement differs from Preparation")
    key = record[JOINT_KEY_OFFSET:CHALLENGE_OFFSET]
    e = int.from_bytes(record[CHALLENGE_OFFSET:SCALAR_OFFSET], "big")
    prescalar = int.from_bytes(record[SCALAR_OFFSET:], "big")
    s = (prescalar + int.from_bytes(witness, "big")) % ORDER
    r = PublicKey.combine_keys([relic_point(key).multiply(e.to_bytes(32, "big")), point(s)])
    x, y = r.point()
    expected = int.from_bytes(hashlib.sha256(digest + (x % ORDER).to_bytes(32, "big")).digest(),
                              "big") % ORDER
    if e != expected:
        raise AssertionError("adapted handoff fails the independent Schnorr challenge")
    return e, s, x, y, prescalar


def run(chain: LocalChain, solc: str, bitcoin: BitcoinRegtest | None = None) -> dict:
    accounts = rpc(chain.url, "eth_accounts", [])
    recipient = to_checksum_address(accounts[1])
    bytecode = compile_contract(solc)
    deploy = chain.send(None, bytecode)
    contract = to_checksum_address(deploy["contractAddress"])
    block = rpc(chain.url, "eth_getBlockByHash", [deploy["blockHash"], False])
    deadline = int(block["timestamp"], 16) + 600
    values = [100_000, 200_000, 300_000, 400_000, 500_000]
    swap_id = secrets.token_hex(16)
    lock_ids = [keccak(text=f"oasis-local-escrow-v1:{swap_id}:{i}") for i in range(K)]
    fund_receipts = []
    bitcoin_result = None
    with memory_file("escrow-all-witnesses") as private, memory_file("escrow-all-statements") as public:
        crypto_tool("prepare", N, private, public)
        statements = os.pread(public, K * 33, 8)
        if len(statements) != K * 33:
            raise AssertionError("missing Preparation statements")
        witness_vector = os.pread(private, K * 32, 8)
        if len(witness_vector) != K * 32:
            raise AssertionError("missing Preparation witnesses")
        transcript = {
            "chain_id": CHAIN_ID, "contract": contract, "funder": chain.sender,
            "preparation_block": deploy["blockHash"], "recipient": recipient,
            "deadline": deadline, "values_wei": values, "lock_ids": [x.hex() for x in lock_ids],
            "ordered_statements": statements.hex(),
        }
        chain_ids = (CHAIN_ID,)
        if bitcoin is not None:
            hashes = tuple(hashlib.sha256(witness_vector[i:i + 32]).digest() for i in (0, 32))
            transcript["bitcoin"], btc_claim, btc_refund = bitcoin.fund(hashes)
            chain_ids = (CHAIN_ID, REGTEST_CONTEXT_ID)
        fixture = PreparationFixture(swap_id, chain_ids, 1,
                                     json.dumps(transcript, sort_keys=True).encode("ascii"))
        nonce, price = chain.nonce(), chain.price()
        intents = [
            eip155_intent(chain_id=CHAIN_ID, sender=chain.sender, contract=contract, recipient=recipient,
                          lock_id=lock_id, deadline=deadline, value=values[i],
                          hprep=bytes.fromhex(fixture.hprep), nonce=nonce + i, price=price)
            for i, lock_id in enumerate(lock_ids)
        ]
        if bitcoin is not None:
            intents[2:4] = [btc_claim.intent(), btc_refund.intent()]
        digests = [bytes.fromhex(item["digest"]) for item in intents]
        with memory_file("escrow-arc-witness", b"OASISW01" + witness_vector) as witnesses, \
             memory_file("escrow-arc-public", b"OASISP01" + statements, sealed=True) as points, \
             memory_file("escrow-intents", b"".join(digests), sealed=True) as digest_fd, \
             memory_file("escrow-handoff") as handoff_fd:
            with prepared_pair(N, 0, MODE, points, fixture.seed, 1,
                               message_digests_fd=digest_fd) as preparation:
                ck, sk, cb, sb, registry = preparation

                # Fund two concrete branches from the admitted registry before Pre-swap.
                for i in (0, 1):
                    offset = REGISTRY_HEADER_BYTES + i * REGISTRY_RECORD_BYTES
                    record = registry[offset:offset + REGISTRY_RECORD_BYTES]
                    if record[:32] != digests[i]:
                        raise AssertionError("registry lost the ordered EIP-155 digest")
                    key_x, key_y = relic_point(record[JOINT_KEY_OFFSET:CHALLENGE_OFFSET]).point()
                    fund_receipts.append(chain.send(contract, calldata(FUND, (
                        lock_ids[i], recipient, deadline, digests[i], key_x, key_y & 1,
                    )), values[i]))
                if chain.balance(contract) != values[0] + values[1]:
                    raise AssertionError("escrow funding balance mismatch")
                measured = _run_pair(N, 0, MODE, points, handoff_fd, fixture.seed, 1,
                                     ck, sk, cb, sb, registry=registry,
                                     message_digests_fd=digest_fd, io_timeout_ms=10_000)
                checked = json.loads(crypto_tool("check", K, handoff_fd, witnesses).stdout)
                if checked["verified_items"] != K or not checked["accepted_withdrawal_extraction"]:
                    raise AssertionError("native Adapt/Extract failed for the handoff")
                handoff = os.pread(handoff_fd, HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES, 0)
                for i, digest in enumerate(digests):
                    offset = HANDOFF_HEADER_BYTES + i * HANDOFF_RECORD_BYTES
                    if handoff[offset:offset + 32] != digest:
                        raise AssertionError("ordered chain digests differ from the live handoff")

        first = proof(handoff, 0, witness_vector[:32], digests[0])
        second = proof(handoff, 1, witness_vector[32:64], digests[1])
        claim_data = calldata(CLAIM, (lock_ids[0], *first[:4]))
        refund_data = calldata(REFUND, (lock_ids[1],))
        chain.reject(contract, calldata(CLAIM, (
            lock_ids[0], first[0], first[4], *first[2:4]
        )), "invalid OASIS signature")
        chain.reject(contract, calldata(CLAIM, (lock_ids[1], *first[:4])), "invalid OASIS signature")
        chain.reject(contract, refund_data, "refund unavailable")
        balance_before = chain.balance(recipient)
        claim = chain.send(contract, claim_data)
        if chain.balance(recipient) - balance_before != values[0]:
            raise AssertionError("claim payment mismatch")
        chain.reject(contract, claim_data, "claim unavailable")
        actual_claim = rpc(chain.url, "eth_getTransactionByHash", [claim["transactionHash"]])
        submitted = bytes.fromhex(actual_claim["input"][2:])
        if submitted != claim_data:
            raise AssertionError("mined claim differs from submitted proof")
        extracted = (decode(CLAIM_TYPES, submitted[4:])[2] - first[4]) % ORDER
        if point(extracted).point() != relic_point(statements[:33]).point():
            raise AssertionError("failed to extract the declared witness from the mined proof")
        if bitcoin is not None:
            bitcoin_result = bitcoin.settle(
                transcript["bitcoin"], btc_claim, btc_refund, extracted.to_bytes(32, "big"))
            bitcoin_result["source_ethereum_claim_txid"] = claim["transactionHash"]
            bitcoin_result["bitcoind_sha256"] = sha256_file(Path(bitcoin.executable))

        rpc(chain.url, "evm_setNextBlockTimestamp", [deadline])
        rpc(chain.url, "evm_mine", [])
        chain.reject(contract, calldata(CLAIM, (lock_ids[1], *second[:4])), "claim unavailable")
        funder_before = chain.balance(chain.sender)
        refund = chain.send(contract, refund_data)
        fee = int(refund["gasUsed"], 16) * int(refund["effectiveGasPrice"], 16)
        if chain.balance(chain.sender) - funder_before + fee != values[1] or chain.balance(contract):
            raise AssertionError("refund payment or ending escrow balance mismatch")
        chain.reject(contract, refund_data, "refund unavailable")

    report = {
        "schema": ("oasis-anvil-regtest-witness-flow-v1" if bitcoin_result
                   else "oasis-anvil-native-escrow-v1"),
        "chain_id": CHAIN_ID, "public_testnet": False, "full_cross_chain_swap": False,
        "scope": "One funded account-chain claim and a separate timeout refund; not ParaSwap atomicity.",
        "envelope": "Legacy EIP-155 relayer transactions; intent digests are not their signing digests.",
        "swap_id": swap_id, "preparation": transcript, "hprep": fixture.hprep,
        "ordered_chain_context_ids": list(chain_ids),
        "mode": MODE, "items_in_preswap": K, "funded_ordinals": [0, 1],
        "native": measured, "ordered_intents": intents,
        "receipts": {"deployment": deploy, "funding": fund_receipts, "claim": claim, "refund": refund},
        "checks": {
            "unadapted_presignature_rejected": True, "wrong_intent_rejected": True,
            "claimed_exact_value": True, "witness_extracted_from_mined_claim": True,
            "early_refund_rejected": True, "late_claim_rejected": True, "refunded_exact_value": True,
            "claim_and_refund_replay_rejected": True,
        },
        "contract_source_sha256": sha256_file(CONTRACT),
        "contract_creation_bytecode_sha256": hashlib.sha256(bytecode).hexdigest(),
        "adapter_source_sha256": {
            name: sha256_file(ROOT / "scripts" / name)
            for name in ("run_anvil_oasis_escrow.py", "run_native_handoff.py",
                         "verify_independent_oracle.py")
        },
        "native_binary_sha256": {
            name: sha256_file(TPC / "bin" / name)
            for name in ("preswap_client", "preswap_server", "host_cycle_tool")
        },
        "tools": {
            "anvil": subprocess.check_output(["anvil", "--version"], text=True).strip(),
            "solc": subprocess.check_output([solc, "--version"], text=True).strip(),
        },
    }
    if bitcoin_result is not None:
        report["scope"] = ("Local Anvil claim to Bitcoin Core P2WSH claim via witness extraction, "
                           "plus separate refunds; not full ParaSwap atomicity.")
        report["bitcoin"] = bitcoin_result
        report["checks"]["bitcoin_bip143_digests_in_live_handoff"] = True
        report["checks"]["extracted_witness_spent_confirmed_p2wsh"] = True
        report["adapter_source_sha256"]["bitcoin_regtest.py"] = sha256_file(
            ROOT / "scripts" / "bitcoin_regtest.py")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--solc", default="solc", help="solc or solcjs executable")
    parser.add_argument("--bitcoind", help="also start a disposable Bitcoin Core regtest node")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error("output already exists")
    anvil, solc = (shutil.which(name) for name in ("anvil", args.solc))
    if not anvil or not solc:
        parser.error("anvil and solc are required")
    bitcoind = shutil.which(args.bitcoind) if args.bitcoind else None
    if args.bitcoind and not bitcoind:
        parser.error("bitcoind executable not found")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [anvil, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(CHAIN_ID),
         "--accounts", "2", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_rpc(url, proc)
        with contextlib.ExitStack() as stack:
            bitcoin = stack.enter_context(regtest(bitcoind, free_port())) if bitcoind else None
            result = run(LocalChain(url), solc, bitcoin)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2)
        output.write("\n")
    print(f"wrote={args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
