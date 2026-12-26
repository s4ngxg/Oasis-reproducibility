#!/usr/bin/env python3
"""Bind checked Signet and finalized Sepolia inputs to one native Pre-swap."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import secrets
import shutil
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from eth_utils import keccak, to_checksum_address

from check_public_testnet import (
    DEVELOPMENT_SIGNERS, ETH_ADDRESS, PreflightError, ReadOnlyRPC, SEPOLIA_CHAIN_ID, SEPOLIA_GENESIS, SIGNET_GENESIS,
    read_cookie, recent_block, testnet_url, verify_sepolia_chain, verify_signet_chain,
)
from public_chain_finality import ETH_HASH, quantity
from run_anvil_oasis_escrow import (
    CLAIM, CLAIM_TYPES, FUND, K, MODE, N, ORDER, calldata, compile_contract, eip155_intent,
    point, proof, relic_point,
)
from run_native_handoff import (
    CHALLENGE_OFFSET, HANDOFF_HEADER_BYTES, HANDOFF_RECORD_BYTES, JOINT_KEY_OFFSET,
    STATEMENT_OFFSET, TPC, _run_pair, crypto_tool, memory_file, prepared_pair,
)
from eth_abi import decode
from preparation_context import PreparationFixture
from signet_swap_intents import FundedLock, P2WSH_SWAP_METHODS, check_funding, uint
from verify_independent_oracle import Point, encode_compressed


SIGNET_CONTEXT_ID = 0x4254430000000002
SEPOLIA_PREPARATION_METHODS = {
    "eth_chainId", "eth_getBlockByNumber", "eth_getCode", "eth_getTransactionCount", "eth_gasPrice",
}
SCHEMA = "oasis-two-ledger-native-preparation-v1"
EXECUTION = 1
ARTIFACT_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class AccountLock:
    contract: str
    funder: str
    recipient: str
    value_wei: int
    deadline_unix: int


def require_testnet_plan(plan: dict) -> tuple[dict, dict]:
    eth, btc = (plan["preparation"][name] for name in ("ethereum", "bitcoin"))
    if (eth["chain_id"] != SEPOLIA_CHAIN_ID or eth["genesis_hash"] != SEPOLIA_GENESIS
            or btc["context_id"] != SIGNET_CONTEXT_ID or btc["genesis_hash"] != SIGNET_GENESIS):
        raise PreflightError("plan is not for Signet and Sepolia")
    return eth, btc


def admit_account_lock(rpc, chain_id: int, config: AccountLock, runtime: bytes, now: int,
                       min_headroom_seconds: int) -> dict:
    uint(config.value_wei, 1, (1 << 256) - 1, "Ethereum lock value")
    uint(config.deadline_unix, 1, (1 << 64) - 1, "Ethereum lock deadline")
    uint(min_headroom_seconds, 1, 604800, "Ethereum deadline headroom")
    addresses = (config.contract, config.funder, config.recipient)
    if any(not ETH_ADDRESS.fullmatch(address) or int(address, 16) == 0 for address in addresses):
        raise PreflightError("invalid Ethereum account or contract address")
    if chain_id == SEPOLIA_CHAIN_ID and any(address.lower() in DEVELOPMENT_SIGNERS for address in addresses):
        raise PreflightError("use dedicated Sepolia accounts, not Anvil development accounts")
    if chain_id == SEPOLIA_CHAIN_ID:
        verify_sepolia_chain(rpc)
    elif quantity(rpc("eth_chainId", [])) != chain_id:
        raise PreflightError("unexpected Ethereum chain ID")
    finalized = rpc("eth_getBlockByNumber", ["finalized", False])
    if (not finalized or not ETH_HASH.fullmatch(finalized["hash"])
            or not recent_block(quantity(finalized["timestamp"]), now, 10800)):
        raise PreflightError("missing or stale finalized Ethereum block")
    timestamp = quantity(finalized["timestamp"])
    if config.deadline_unix - max(timestamp, now) < min_headroom_seconds:
        raise PreflightError("insufficient time remains before the Ethereum deadline")
    block = hex(quantity(finalized["number"]))
    contract, funder, recipient = map(to_checksum_address, addresses)
    if not runtime or rpc("eth_getCode", [contract, block]) != "0x" + runtime.hex():
        raise PreflightError("deployed escrow does not match the compiled artifact")
    if any(rpc("eth_getCode", [account, block]) != "0x" for account in (funder, recipient)):
        raise PreflightError("the experiment requires plain signing accounts")
    nonce = quantity(rpc("eth_getTransactionCount", [funder, block]))
    price = quantity(rpc("eth_gasPrice", []))
    if rpc("eth_getBlockByNumber", [block, False])["hash"] != finalized["hash"]:
        raise PreflightError("Ethereum block changed while checking Preparation")
    return {
        **asdict(config), "chain_id": chain_id, "contract": contract, "funder": funder, "recipient": recipient,
        "finalized_height": int(block, 16), "finalized_block_hash": finalized["hash"],
        "finalized_timestamp": timestamp, "intent_nonce": nonce, "intent_price_wei": price,
        "genesis_hash": SEPOLIA_GENESIS if chain_id == SEPOLIA_CHAIN_ID else
            rpc("eth_getBlockByNumber", ["0x0", False])["hash"],
        "contract_runtime_sha256": hashlib.sha256(runtime).hexdigest(),
    }


def private_input(path: Path, length: int) -> bytes:
    if path.resolve().is_relative_to(ARTIFACT_ROOT):
        raise PreflightError("private files must be outside the artifact repository")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_size != length):
            raise PreflightError("private input must be an owned regular file of the expected size, accessible only to its owner")
        data = stream.read(length + 1)
    if len(data) != length:
        raise PreflightError("private input changed while reading")
    return data


def write_private(path: Path, data: bytes) -> None:
    if path.resolve().is_relative_to(ARTIFACT_ROOT):
        raise PreflightError("private files must be outside the artifact repository")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def fixture_for(transcript: dict) -> PreparationFixture:
    return PreparationFixture(
        transcript["swap_id"], (transcript["ethereum"]["chain_id"], transcript["bitcoin"]["context_id"]), 1,
        json.dumps(transcript, sort_keys=True, separators=(",", ":")).encode("ascii"),
    )


def ordered_intents(transcript: dict, fixture: PreparationFixture) -> list[dict]:
    ethereum = transcript["ethereum"]
    claim, refund = FundedLock(**transcript["bitcoin"]["lock"]).branches()
    eth = eip155_intent(
        chain_id=ethereum["chain_id"], sender=ethereum["funder"], contract=ethereum["contract"],
        recipient=ethereum["recipient"], lock_id=bytes.fromhex(transcript["escrow_lock_id"]),
        deadline=ethereum["deadline_unix"], value=ethereum["value_wei"], hprep=bytes.fromhex(fixture.hprep),
        nonce=ethereum["intent_nonce"], price=ethereum["intent_price_wei"],
    )
    intents = [eth, claim.intent(), refund.intent()]
    for ordinal in range(len(intents), K):
        control_digest = hashlib.sha256(
            b"OASIS-TWO-LEDGER-CONTROL-v1" + bytes.fromhex(fixture.hprep) + bytes([ordinal])
        ).hexdigest()
        intents.append({"digest": control_digest, "digest_kind": "host-fixture-control-not-settled"})
    return intents


def escrow_funding(ethereum: dict, lock_id: bytes, eth_digest: bytes, handoff: bytes) -> dict:
    offset = HANDOFF_HEADER_BYTES
    keyx, keyy = relic_point(handoff[offset + JOINT_KEY_OFFSET:offset + CHALLENGE_OFFSET]).point()
    if not 0 < keyx < ORDER:
        raise PreflightError("native key cannot be used by the Ethereum verifier")
    data = calldata(FUND, (lock_id, ethereum["recipient"], ethereum["deadline_unix"], eth_digest, keyx, keyy & 1))
    return {
        "chain_id": ethereum["chain_id"], "from": ethereum["funder"], "to": ethereum["contract"],
        "input": "0x" + data.hex(), "value_wei": ethereum["value_wei"],
    }


def prepare(ethereum: dict, funding: dict, lock: FundedLock, witness: bytes, *,
            bitcoin_context_id: int, bitcoin_genesis: str) -> tuple[dict, bytes]:
    value = int.from_bytes(witness, "big")
    if (len(witness) != 32 or not 0 < value < ORDER
            or hashlib.sha256(witness).hexdigest() != lock.witness_sha256):
        raise PreflightError("private witness does not match the locked Bitcoin script")
    claim, _ = lock.branches()
    if (funding["funding_inclusion"]["txid"] != lock.funding_txid or funding["funding_vout"] != lock.funding_vout
            or funding["funding_sats"] != lock.funding_sats or funding["witness_script"] != claim.witness_script.hex()):
        raise PreflightError("Bitcoin funding evidence does not match the planned lock")
    swap_id = secrets.token_hex(16)
    chain_id = ethereum["chain_id"]
    lock_id = keccak(text=f"oasis-two-ledger-escrow-v1:{chain_id}:{swap_id}")
    with memory_file("two-ledger-private") as private, memory_file("two-ledger-points") as points:
        crypto_tool("prepare", N, private, points)
        rest_witnesses = os.pread(private, (K - 1) * 32, 8 + 32)
        rest_points = os.pread(points, (K - 1) * 33, 8 + 33)
    if len(rest_witnesses) != (K - 1) * 32 or len(rest_points) != (K - 1) * 33:
        raise AssertionError("incomplete native fixture vector")
    witness_point = encode_compressed(Point(*point(value).point()))
    statements = witness_point + rest_points
    transcript = {
        "swap_id": swap_id, "ethereum": ethereum, "escrow_lock_id": lock_id.hex(),
        "bitcoin": {"context_id": bitcoin_context_id, "genesis_hash": bitcoin_genesis,
                    "lock": asdict(lock), "funding": funding},
        "ordered_statement_vector": statements.hex(),
    }
    fixture = fixture_for(transcript)
    intents = ordered_intents(transcript, fixture)
    digests = [bytes.fromhex(intent["digest"]) for intent in intents]
    with memory_file("two-ledger-witnesses", b"OASISW01" + witness + rest_witnesses) as witnesses, \
         memory_file("two-ledger-statements", b"OASISP01" + statements, sealed=True) as public, \
         memory_file("two-ledger-signing-digests", b"".join(digests), sealed=True) as messages, \
         memory_file("two-ledger-handoff") as output:
        with prepared_pair(N, 0, MODE, public, fixture.seed, EXECUTION, message_digests_fd=messages) as keys:
            ck, sk, cb, sb, registry = keys
            measured = _run_pair(N, 0, MODE, public, output, fixture.seed, EXECUTION, ck, sk, cb, sb,
                                 registry=registry, message_digests_fd=messages, io_timeout_ms=10000)
        checked = json.loads(crypto_tool("check", K, output, witnesses).stdout)
        handoff = os.pread(output, HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES, 0)
    if len(handoff) != HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES or checked["verified_items"] != K:
        raise AssertionError("incomplete native handoff")
    for i, digest in enumerate(digests):
        offset = HANDOFF_HEADER_BYTES + i * HANDOFF_RECORD_BYTES
        if handoff[offset:offset + 32] != digest:
            raise AssertionError("handoff item order or digest changed")
    report = {
        "schema": SCHEMA, "transactions_sent": 0, "swap_executed": False, "mode": MODE,
        "scope": "One native fixture arc with two chain adapters; no global atomicity or distributed custody claim.",
        "preparation": transcript, "hprep": fixture.hprep, "key_epoch": 1,
        "ordered_context_ids": [chain_id, bitcoin_context_id], "ordered_intents": intents,
        "native": {**measured, **checked},
        "native_binary_sha256": {
            name: hashlib.sha256((TPC / "bin" / name).read_bytes()).hexdigest()
            for name in ("preswap_client", "preswap_server", "host_cycle_tool")
        },
        "native_handoff_sha256": hashlib.sha256(handoff).hexdigest(),
        "ethereum_funding_call": escrow_funding(ethereum, lock_id, digests[0], handoff),
    }
    return report, handoff


def require_handoff(plan: dict, handoff: bytes) -> None:
    if (plan["schema"] != SCHEMA or plan["native_handoff_sha256"] != hashlib.sha256(handoff).hexdigest()
            or len(handoff) != HANDOFF_HEADER_BYTES + K * HANDOFF_RECORD_BYTES):
        raise PreflightError("private handoff does not match the prepared plan")
    transcript = plan["preparation"]
    fixture = fixture_for(transcript)
    intents = ordered_intents(transcript, fixture)
    statements = bytes.fromhex(transcript["ordered_statement_vector"])
    if (fixture.hprep != plan["hprep"] or intents != plan["ordered_intents"] or len(statements) != K * 33
            or plan["key_epoch"] != fixture.key_epoch or plan["ordered_context_ids"] != list(fixture.ordered_chain_ids)):
        raise PreflightError("prepared context or ordered intents changed")
    for i, intent in enumerate(intents):
        offset = HANDOFF_HEADER_BYTES + i * HANDOFF_RECORD_BYTES
        if (handoff[offset:offset + 32].hex() != intent["digest"]
                or handoff[offset + STATEMENT_OFFSET:offset + JOINT_KEY_OFFSET] != statements[i * 33:(i + 1) * 33]):
            raise PreflightError("native handoff differs from the prepared message or statement")
    expected = escrow_funding(transcript["ethereum"], bytes.fromhex(transcript["escrow_lock_id"]),
                              bytes.fromhex(intents[0]["digest"]), handoff)
    if plan["ethereum_funding_call"] != expected:
        raise PreflightError("prepared funding call changed")


def claim_calldata(plan: dict, handoff: bytes, witness: bytes) -> bytes:
    require_handoff(plan, handoff)
    if hashlib.sha256(witness).hexdigest() != plan["preparation"]["bitcoin"]["lock"]["witness_sha256"]:
        raise PreflightError("witness does not match the funded Bitcoin hashlock")
    statement = bytes.fromhex(plan["ordered_intents"][0]["digest"])
    e, s, x, y, _ = proof(handoff, 0, witness, statement)
    return calldata(CLAIM, (bytes.fromhex(plan["preparation"]["escrow_lock_id"]), e, s, x, y))


def extract_linked_witness(plan: dict, handoff: bytes, mined_claim_data: bytes) -> bytes:
    """After checking ledger inclusion and destination, extract and verify the preimage."""
    require_handoff(plan, handoff)
    if len(mined_claim_data) != 4 + 5 * 32:
        raise PreflightError("unexpected Ethereum claim calldata length")
    _, _, s, _, _ = decode(CLAIM_TYPES, mined_claim_data[4:])
    end = HANDOFF_HEADER_BYTES + HANDOFF_RECORD_BYTES
    prescalar = int.from_bytes(handoff[end - 32:end], "big")
    value = (s - prescalar) % ORDER
    if value == 0:
        raise PreflightError("mined claim did not release a valid witness")
    extracted = value.to_bytes(32, "big")
    if mined_claim_data != claim_calldata(plan, handoff, extracted):
        raise PreflightError("Ethereum claim calldata is not bound to the planned swap")
    return extracted


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sepolia-rpc-url-file", type=Path, required=True)
    parser.add_argument("--account-lock", type=Path, required=True)
    parser.add_argument("--min-sepolia-headroom-seconds", type=int, required=True)
    parser.add_argument("--solc", default="solc")
    parser.add_argument("--signet-cookie", type=Path, required=True)
    parser.add_argument("--signet-rpc-port", type=int, default=38332)
    parser.add_argument("--funded-lock", type=Path, required=True)
    parser.add_argument("--funding-block-hash", required=True)
    parser.add_argument("--min-signet-confirmations", type=int, required=True)
    parser.add_argument("--min-refund-headroom-blocks", type=int, required=True)
    parser.add_argument("--private-witness", type=Path, required=True)
    parser.add_argument("--private-handoff-out", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if (not 1 <= args.signet_rpc_port <= 65535 or args.out.resolve() == args.private_handoff_out.resolve()
            or any(p.exists() or p.is_symlink() for p in (args.out, args.private_handoff_out))):
        parser.error("invalid port or output paths")
    solc = shutil.which(args.solc)
    if not solc:
        parser.error("Solidity compiler not found")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        witness = private_input(args.private_witness, 32)
        account = AccountLock(**json.loads(args.account_lock.read_text()))
        lock = FundedLock(**json.loads(args.funded_lock.read_text()))
        bitcoin = ReadOnlyRPC(f"http://127.0.0.1:{args.signet_rpc_port}", P2WSH_SWAP_METHODS,
                              read_cookie(args.signet_cookie))
        ethereum = ReadOnlyRPC(testnet_url(args.sepolia_rpc_url_file.read_text().strip()),
                               SEPOLIA_PREPARATION_METHODS)
        now = int(time.time())
        verify_signet_chain(bitcoin, now, 10800)
        funding, _, _ = check_funding(bitcoin, lock, args.funding_block_hash,
                                      confirmations=args.min_signet_confirmations,
                                      refund_headroom_blocks=args.min_refund_headroom_blocks)
        admitted = admit_account_lock(ethereum, SEPOLIA_CHAIN_ID, account, compile_contract(solc, runtime=True),
                                     now, args.min_sepolia_headroom_seconds)
        plan, handoff = prepare(admitted, funding, lock, witness, bitcoin_context_id=SIGNET_CONTEXT_ID,
                                bitcoin_genesis=SIGNET_GENESIS)
        write_private(args.private_handoff_out, handoff)
        with args.out.open("x", encoding="utf-8") as output:
            json.dump(plan, output, indent=2)
            output.write("\n")
    except PreflightError as error:
        parser.exit(1, f"two-ledger Preparation failed: {error}\n")
    except (AssertionError, AttributeError, KeyError, OSError, RuntimeError, ValueError, TypeError):
        parser.exit(1, "two-ledger Preparation failed: invalid configuration, RPC data, or native handoff\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
