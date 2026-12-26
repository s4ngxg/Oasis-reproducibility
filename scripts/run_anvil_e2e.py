#!/usr/bin/env python3
"""Run the local Preparation -> OASIS lifecycle -> Anvil RPC path.

This is an Ethereum local-chain integration gate. It uses Anvil's deterministic
development account, never writes a private key to evidence, and does not claim
Sepolia or production ParaSwap deployment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

from eth_account import Account
from eth_account._utils.legacy_transactions import (  # noqa: E402
    serializable_unsigned_transaction_from_dict,
)
from eth_utils import to_checksum_address

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "src"))

from paraswap_lifecycle import CLIENT, SERVER, Config, Lifecycle, NativePreSigningBackend  # noqa: E402
from preparation_context import (  # noqa: E402
    PreparationFixture,
    account_like_digest,
)


ANVIL_PRIVATE_KEY = (
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
)
CHAIN_ID = 31337
RPC_TIMEOUT_SECONDS = 5


def rpc(url: str, method: str, params: list[object]) -> object:
    request = urllib.request.Request(
        url,
        data=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        }).encode("ascii"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=RPC_TIMEOUT_SECONDS) as response:
        payload = json.loads(response.read().decode("ascii"))
    if payload.get("error") is not None:
        raise RuntimeError(f"{method} failed: {payload['error']}")
    return payload["result"]


def wait_for_rpc(url: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("anvil exited before JSON-RPC became ready")
        try:
            rpc(url, "eth_chainId", [])
            return
        except (OSError, urllib.error.URLError, TimeoutError):
            time.sleep(0.05)
    raise TimeoutError("timed out waiting for Anvil JSON-RPC")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def hex_int(value: str) -> int:
    return int(value, 16)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--participants", type=int, default=3)
    parser.add_argument("--mode", default="batch-joint-presigning-batch-verification",
                        choices=["phase-coalesced-itemwise", "batch-joint-presigning-batch-verification"])
    args = parser.parse_args()
    if args.participants < 3:
        parser.error("participants must be at least 3")
    anvil = shutil.which("anvil")
    if anvil is None:
        parser.error("anvil is required for this integration gate")
    try:
        from eth_account import Account as _  # noqa: F401
    except ImportError as error:
        parser.error(f"eth-account is required for signing: {error}")

    port = free_port()
    url = f"http://127.0.0.1:{port}"
    process = subprocess.Popen(
        [
            anvil, "--host", "127.0.0.1", "--port", str(port),
            "--chain-id", str(CHAIN_ID), "--accounts", "2",
            "--balance", "1000", "--silent",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        wait_for_rpc(url, process)
        total_started = time.monotonic_ns()
        chain_id = hex_int(str(rpc(url, "eth_chainId", [])))
        accounts = [str(value) for value in rpc(url, "eth_accounts", [])]
        signer = Account.from_key(ANVIL_PRIVATE_KEY)
        if chain_id != CHAIN_ID or not accounts or accounts[0].lower() != signer.address.lower():
            raise AssertionError("Anvil chain/account identity mismatch")
        recipient = to_checksum_address(accounts[1])
        nonce = hex_int(str(rpc(url, "eth_getTransactionCount", [signer.address, "latest"])))
        gas_price = hex_int(str(rpc(url, "eth_gasPrice", [])))
        source_block = hex_int(str(rpc(url, "eth_blockNumber", [])))
        balance = hex_int(str(rpc(url, "eth_getBalance", [signer.address, "latest"])))
        gas_limit = 50_000
        value = 1
        transcript = json.dumps({
            "schema": "OASIS-ANVIL-PREPARATION-v1",
            "chain_id": chain_id,
            "source_block": source_block,
            "signer": signer.address.lower(),
            "recipient": recipient.lower(),
            "nonce": nonce,
            "gas_price": gas_price,
            "gas_limit": gas_limit,
            "value": value,
            "balance": balance,
        }, sort_keys=True, separators=(",", ":")).encode("ascii")
        fixture = PreparationFixture(
            swap_id=f"anvil-oasis-e2e-{source_block}",
            ordered_chain_ids=(chain_id,),
            key_epoch=1,
            preparation_transcript=transcript,
        )
        data = b"OASIS-ANVIL-E2E-v1|" + bytes.fromhex(fixture.hprep)

        transaction = {
            "nonce": nonce,
            "gasPrice": gas_price,
            "gas": gas_limit,
            "to": recipient,
            "value": value,
            "data": data,
            "chainId": chain_id,
        }
        signed = Account.sign_transaction(transaction, ANVIL_PRIVATE_KEY)
        # eth-account renamed this attribute; avoid evaluating the legacy
        # fallback eagerly because newer versions no longer expose it.
        if hasattr(signed, "raw_transaction"):
            raw = signed.raw_transaction
        else:
            raw = signed.rawTransaction
        expected_message_hash = account_like_digest(
            chain_id=chain_id,
            nonce=nonce,
            sender=bytes.fromhex(signer.address[2:]),
            recipient=bytes.fromhex(recipient[2:]),
            value=value,
            gas_limit=gas_limit,
            gas_price=gas_price,
            data=data,
        ).hex()
        # Compare against eth-account's own legacy EIP-155 encoder, rather
        # than the signed transaction hash (which includes the signature).
        actual_message_hash = serializable_unsigned_transaction_from_dict(
            transaction
        ).hash().hex()
        if actual_message_hash != expected_message_hash:
            raise AssertionError(
                "EIP-155 signing digest mismatch: "
                f"expected={expected_message_hash} actual={actual_message_hash}"
            )
        native_context_digest = hashlib.sha256(
            b"OASIS-NATIVE-CONTEXT-v2|" +
            bytes.fromhex(fixture.seed) + bytes.fromhex(actual_message_hash)
        ).hexdigest()
        backend = NativePreSigningBackend()
        lifecycle = Lifecycle(Config(
            participants=args.participants,
            mode=args.mode,
            seed=fixture.seed,
            preparation_digest=fixture.hprep,
            native_context_seed=native_context_digest,
            native_message_digests=(actual_message_hash,) * (2 * args.participants - 1),
            base_port=free_port(),
            timeout_seconds=120,
            pre_swap_budget_seconds=120.0,
        ), backend)
        lifecycle.prepare()
        preswap_started = time.monotonic_ns()
        if not lifecycle.pre_swap():
            raise AssertionError("native Pre-swap rejected bound transaction vector")
        preswap_finished = time.monotonic_ns()
        if not lifecycle.share_witnesses():
            raise AssertionError("local witness-sharing model failed")
        lifecycle.swap()
        lifecycle_report = lifecycle.report()
        if not lifecycle_report.get("outputs_exported"):
            raise AssertionError("native lifecycle did not export a complete vector")
        if lifecycle_report.get("preparation_digest") != fixture.hprep:
            raise AssertionError("lifecycle did not retain Anvil hprep")
        if lifecycle_report.get("phase") != "complete":
            raise AssertionError("native lifecycle did not reach complete")
        broadcast_started = time.monotonic_ns()
        tx_hash = str(rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex()]))
        receipt = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            receipt = rpc(url, "eth_getTransactionReceipt", [tx_hash])
            if receipt is not None:
                break
            time.sleep(0.05)
        if not isinstance(receipt, dict) or hex_int(str(receipt["status"])) != 1:
            raise AssertionError("Anvil transaction did not obtain a successful receipt")
        receipt_received = time.monotonic_ns()
        observed = rpc(url, "eth_getTransactionByHash", [tx_hash])
        if not isinstance(observed, dict):
            raise AssertionError("Anvil transaction lookup returned no transaction")
        if str(observed["from"]).lower() != signer.address.lower():
            raise AssertionError("sender mismatch in mined transaction")
        if str(observed["to"]).lower() != recipient.lower():
            raise AssertionError("recipient mismatch in mined transaction")
        if str(observed["input"]).lower() != "0x" + data.hex():
            raise AssertionError("transaction data mismatch in mined transaction")
        if hex_int(str(observed["nonce"])) != nonce:
            raise AssertionError("nonce mismatch in mined transaction")
        if hex_int(str(observed["value"])) != value:
            raise AssertionError("value mismatch in mined transaction")
        if hex_int(str(observed["gas"])) != gas_limit:
            raise AssertionError("gas-limit mismatch in mined transaction")
        if hex_int(str(observed["gasPrice"])) != gas_price:
            raise AssertionError("gas-price mismatch in mined transaction")

        evidence = {
            "schema": "oasis-anvil-e2e-v1",
            "mode": args.mode,
            "participants": args.participants,
            "public_chain": False,
            "timing": {
                "clock": "monotonic_ns",
                "t_pre_ms": (preswap_finished - preswap_started) / 1e6,
                "broadcast_receipt_ms": (receipt_received - broadcast_started) / 1e6,
                "t_total_ms": (receipt_received - total_started) / 1e6,
                "scope": "RPC Preparation, native Pre-swap, ECDSA signing and local automined receipt; not full atomic swap",
                "anvil_startup_included": False,
                "claim_refund_measured": False,
            },
            "chain": "anvil-local-ethereum",
            "chain_id": chain_id,
            "rpc": "http://127.0.0.1:<ephemeral-port>",
            "preparation": {
                "source": "anvil-rpc-chain-state",
                "transcript_schema": "OASIS-ANVIL-PREPARATION-v1",
                "transcript_sha256": hashlib.sha256(transcript).hexdigest(),
                "hprep": fixture.hprep,
                "seed": fixture.seed,
                "ordered_chain_ids": list(fixture.ordered_chain_ids),
                "key_epoch": fixture.key_epoch,
            },
            "lifecycle": {
                "native_context_seed": native_context_digest,
                "native_item_message_digest": actual_message_hash,
                "workload": "same Ethereum transaction repeated across component items",
                "ethereum_authorization": "separate development-account ECDSA; native signatures are Schnorr",
                "phase": lifecycle_report["phase"],
                "outputs_exported": lifecycle_report["outputs_exported"],
                "preparation_digest": lifecycle_report["preparation_digest"],
                "report_sha256": hashlib.sha256(
                    json.dumps(lifecycle_report, sort_keys=True).encode("ascii")
                ).hexdigest(),
            },
            "transaction": {
                "sender": signer.address,
                "nonce": nonce,
                "gas_price": gas_price,
                "gas_limit": gas_limit,
                "recipient": recipient,
                "value": value,
                "data_sha256": hashlib.sha256(data).hexdigest(),
                "eip155_message_hash": expected_message_hash,
                "tx_hash": tx_hash,
                "receipt_status": hex_int(str(receipt["status"])),
                "block_number": hex_int(str(receipt["blockNumber"])),
            },
            "provenance": {
                "client_binary_sha256": sha256_file(CLIENT),
                "server_binary_sha256": sha256_file(SERVER),
                "script_sha256": sha256_file(Path(__file__)),
                "preparation_source_sha256": sha256_file(ROOT / "src" / "preparation_context.py"),
                "lifecycle_source_sha256": sha256_file(ROOT / "src" / "paraswap_lifecycle.py"),
                "private_key_recorded": False,
                "public_chain": False,
            },
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(evidence, indent=2) + "\n", encoding="ascii")
        print(f"anvil_e2e=PASS tx={tx_hash} block={evidence['transaction']['block_number']}")
        print(f"wrote={args.output}")
        return 0
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()


if __name__ == "__main__":
    raise SystemExit(main())
