#!/usr/bin/env python3
"""Derive claim and refund BIP-143 intents for one confirmed P2WSH outpoint."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from coincurve import PrivateKey, PublicKey
from Crypto.Hash import RIPEMD160

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bitcoin_regtest import COIN, locked_script, sha256, with_witness
from check_public_testnet import PreflightError, ReadOnlyRPC, SIGNET_GENESIS, TXID, read_cookie, sats, verify_signet_chain
from preparation_context import BitcoinInput, bitcoin_bip143_sighash, bitcoin_like_transaction
from public_chain_finality import SIGNET_SETTLEMENT_METHODS, check_signet_inclusion


MAX_MONEY = 21_000_000 * COIN
DUST_MARGIN_SATS = 330
P2WSH_SWAP_METHODS = SIGNET_SETTLEMENT_METHODS | {"getblockchaininfo", "gettxout"}


def uint(value: int, minimum: int, maximum: int, label: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise PreflightError(f"invalid {label}")
    return value


def compressed(hex_key: str) -> bytes:
    if not re.fullmatch(r"(02|03)[0-9a-f]{64}", hex_key):
        raise PreflightError("invalid compressed public key")
    key = bytes.fromhex(hex_key)
    if PublicKey(key).format() != key:
        raise PreflightError("invalid compressed public key")
    return key


def output_script(public_key: bytes) -> bytes:
    return b"\x00\x14" + RIPEMD160.new(sha256(public_key)).digest()


@dataclass(frozen=True)
class Bip143Branch:
    outpoint: BitcoinInput
    amount: int
    witness_script: bytes
    public_key: bytes
    locktime: int
    fee: int
    hashlock: bytes

    @property
    def outputs(self) -> tuple[tuple[int, bytes], ...]:
        return ((self.amount - self.fee, output_script(self.public_key)),)

    def digest(self) -> bytes:
        return bitcoin_bip143_sighash(
            version=2, inputs=(self.outpoint,), input_index=0, script_code=self.witness_script,
            input_amount=self.amount, outputs=self.outputs, locktime=self.locktime,
        )

    def unsigned(self) -> bytes:
        return bitcoin_like_transaction(version=2, inputs=(self.outpoint,),
                                        outputs=self.outputs, locktime=self.locktime)

    def assemble(self, signature: bytes, witness: bytes | None) -> bytes:
        if self.locktime:
            if witness is not None:
                raise PreflightError("refund cannot publish a witness")
            branch = (b"",)
        else:
            if witness is None or len(witness) != 32 or sha256(witness) != self.hashlock:
                raise PreflightError("claim witness does not match the hashlock")
            branch = (witness, b"\x01")
        try:
            valid_signature = bool(signature and signature[-1] == 1 and PublicKey(self.public_key).verify(
                signature[:-1], self.digest(), hasher=None
            ))
        except ValueError:
            valid_signature = False
        if not valid_signature:
            raise PreflightError("signature does not authorize the bound spend")
        return with_witness(self.unsigned(), (signature, *branch, self.witness_script))

    def sign(self, key: PrivateKey, witness: bytes | None) -> bytes:
        """Local signer helper. The runner never broadcasts or accepts private keys."""
        if key.public_key.format() != self.public_key:
            raise PreflightError("wrong signing key for branch")
        return self.assemble(key.sign(self.digest(), hasher=None) + b"\x01", witness)

    def intent(self) -> dict:
        return {
            "digest_kind": "segwit-v0-bip143-sighash-all", "digest": self.digest().hex(),
            "txid": sha256(sha256(self.unsigned()))[::-1].hex(), "unsigned_transaction": self.unsigned().hex(),
            "sequence": self.outpoint.sequence, "nlocktime": self.locktime,
            "public_key": self.public_key.hex(), "payout_sats": self.outputs[0][0],
            "destination_script": self.outputs[0][1].hex(), "fee_sats": self.fee,
        }


@dataclass(frozen=True)
class SwapTerms:
    funding_sats: int
    witness_sha256: str
    claim_public_key: str
    refund_public_key: str
    refund_height: int
    claim_fee_sats: int
    refund_fee_sats: int

    def script_parts(self) -> tuple[bytes, bytes, bytes, bytes]:
        if not TXID.fullmatch(self.witness_sha256):
            raise PreflightError("invalid witness hash")
        amount = uint(self.funding_sats, DUST_MARGIN_SATS + 1, MAX_MONEY, "funding amount")
        height = uint(self.refund_height, 1, 499_999_999, "refund height")
        uint(self.claim_fee_sats, 1, amount - DUST_MARGIN_SATS, "claim fee")
        uint(self.refund_fee_sats, 1, amount - DUST_MARGIN_SATS, "refund fee")
        claim, refund = compressed(self.claim_public_key), compressed(self.refund_public_key)
        if claim == refund:
            raise PreflightError("use distinct claim and refund keys")
        digest = bytes.fromhex(self.witness_sha256)
        return claim, refund, digest, locked_script(digest, claim, refund, height)

    def funding_intent(self) -> dict:
        *_, script = self.script_parts()
        return {
            "schema": "oasis-signet-p2wsh-funding-draft-v1", "genesis_hash": SIGNET_GENESIS,
            "transactions_sent": 0, "terms": asdict(self), "witness_script": script.hex(),
            "funding_script_pubkey": "0020" + sha256(script).hex(),
        }


@dataclass(frozen=True)
class FundedLock(SwapTerms):
    funding_txid: str
    funding_vout: int

    def branches(self) -> tuple[Bip143Branch, Bip143Branch]:
        if not TXID.fullmatch(self.funding_txid):
            raise PreflightError("invalid funding txid")
        vout = uint(self.funding_vout, 0, 0xFFFFFFFF, "funding vout")
        claim, refund, digest, script = self.script_parts()
        txid = bytes.fromhex(self.funding_txid)[::-1]
        return (
            Bip143Branch(BitcoinInput(txid, vout), self.funding_sats, script, claim, 0,
                         self.claim_fee_sats, digest),
            Bip143Branch(BitcoinInput(txid, vout, sequence=0xFFFFFFFE),
                         self.funding_sats, script, refund, self.refund_height, self.refund_fee_sats, digest),
        )


def check_funding(rpc, lock: FundedLock, block_hash: str, *,
                  confirmations: int, refund_headroom_blocks: int) -> tuple[dict, Bip143Branch, Bip143Branch]:
    """Bind both messages to one funding output that is still unspent."""
    claim, refund = lock.branches()
    uint(confirmations, 1, 1000, "confirmation minimum")
    uint(refund_headroom_blocks, 1, 100_000, "refund headroom")
    inclusion = check_signet_inclusion(rpc, lock.funding_txid, block_hash, confirmations)
    if inclusion is None:
        raise PreflightError("funding transaction has not met the confirmation requirement")
    utxo = rpc("gettxout", [lock.funding_txid, lock.funding_vout, True])
    if (utxo is None or utxo["coinbase"] is not False or type(utxo["confirmations"]) is not int
            or utxo["confirmations"] < confirmations):
        raise PreflightError("funding output is missing, spent, coinbase or unconfirmed")
    script_pubkey = b"\x00\x20" + sha256(claim.witness_script)
    if sats(utxo["value"]) != claim.amount or utxo["scriptPubKey"]["hex"] != script_pubkey.hex():
        raise PreflightError("funding amount or P2WSH script does not match the lock")
    tip = uint(rpc("getblockcount", []), 0, 499_999_999, "tip height")
    if (utxo["bestblock"] != rpc("getblockhash", [tip])
            or block_hash != rpc("getblockhash", [inclusion["block_height"]])
            or utxo["confirmations"] != tip - inclusion["block_height"] + 1):
        raise PreflightError("active Bitcoin chain changed while checking the funding output")
    if refund.locktime - tip < refund_headroom_blocks:
        raise PreflightError("insufficient blocks remain before the refund lock height")
    return {
        "funding_inclusion": inclusion, "funding_vout": lock.funding_vout, "funding_sats": claim.amount,
        "funding_script_pubkey": script_pubkey.hex(), "witness_script": claim.witness_script.hex(),
        "witness_sha256": lock.witness_sha256, "tip_height": tip, "tip_hash": utxo["bestblock"],
        "refund_headroom_blocks": refund.locktime - tip,
    }, claim, refund


def prepare_refund(lock: FundedLock, key: PrivateKey) -> tuple[dict, bytes]:
    # Funding can succeed even when native Preparation never does.
    _, refund = lock.branches()
    return refund.intent(), refund.sign(key, None)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--draft", action="store_true", help="offline funding script, before an outpoint exists")
    parser.add_argument("--signet-cookie", type=Path)
    parser.add_argument("--signet-rpc-port", type=int, default=38332)
    parser.add_argument("--lock-spec", type=Path, required=True)
    parser.add_argument("--funding-block-hash")
    parser.add_argument("--min-confirmations", type=int)
    parser.add_argument("--min-refund-headroom-blocks", type=int)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.signet_rpc_port <= 65535 or args.out.exists() or args.out.is_symlink():
        parser.error("invalid RPC port or output already exists")
    required = (args.signet_cookie, args.funding_block_hash, args.min_confirmations,
                args.min_refund_headroom_blocks)
    if args.draft and any(value is not None for value in required):
        parser.error("draft mode is offline and does not take funding confirmation options")
    if not args.draft and any(value is None for value in required):
        parser.error("funded mode requires the Signet cookie, block hash, confirmation minimum and headroom")
    try:
        spec = json.loads(args.lock_spec.read_text())
        if args.draft:
            report = SwapTerms(**spec).funding_intent()
        else:
            lock = FundedLock(**spec)
            lock.branches()
            rpc = ReadOnlyRPC(f"http://127.0.0.1:{args.signet_rpc_port}",
                              P2WSH_SWAP_METHODS, read_cookie(args.signet_cookie))
            verify_signet_chain(rpc, int(time.time()), 10800)
            funding, claim, refund = check_funding(
                rpc, lock, args.funding_block_hash, confirmations=args.min_confirmations,
                refund_headroom_blocks=args.min_refund_headroom_blocks,
            )
            report = {
                "schema": "oasis-signet-p2wsh-intents-v1", "genesis_hash": SIGNET_GENESIS,
                "transactions_sent": 0, "scope": "Funded signing intents, not swap or settlement evidence.",
                **funding, "claim": claim.intent(), "refund": refund.intent(),
            }
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
    except PreflightError as error:
        parser.exit(1, f"Signet intent derivation failed: {error}\n")
    except (OSError, TypeError, ValueError, KeyError, ArithmeticError, AttributeError):
        parser.exit(1, "Signet intent derivation failed: malformed input or RPC data, or file access failed\n")
    print(f"wrote={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
