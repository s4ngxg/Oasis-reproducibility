"""Local Bitcoin Core settlement for the two-ledger OASIS integration gate."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

from coincurve import PrivateKey
from Crypto.Hash import RIPEMD160

from preparation_context import BitcoinInput, _compact_size, bitcoin_bip143_sighash, bitcoin_like_transaction

# Artifact namespace identifier. The actual Bitcoin network is bound by its genesis hash.
REGTEST_CONTEXT_ID = 0x4254430000000001
COIN = 100_000_000
FEE = 1000


def sha256(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def push(data: bytes) -> bytes:
    if not 0 < len(data) <= 75:
        raise ValueError("expected a direct Bitcoin Script push")
    return bytes((len(data),)) + data


def script_number(value: int) -> bytes:
    if not 0 < value < 500_000_000:
        raise ValueError("invalid CLTV block height")
    if value <= 16:
        return bytes((0x50 + value,))
    encoded = value.to_bytes((value.bit_length() + 7) // 8, "little")
    return push(encoded + (b"\0" if encoded[-1] & 128 else b""))


def locked_script(digest: bytes, claim_key: bytes, refund_key: bytes, height: int) -> bytes:
    if len(digest) != 32 or len(claim_key) != 33 or len(refund_key) != 33:
        raise ValueError("invalid hashlock or key encoding")
    # IF SIZE 32 EQUALVERIFY SHA256 <hash> EQUALVERIFY <claim key>
    # ELSE <height> CLTV DROP <refund key> ENDIF CHECKSIG.
    return (b"\x63\x82" + push(b"\x20") + b"\x88\xa8" + push(digest) + b"\x88"
            + push(claim_key) + b"\x67" + script_number(height) + b"\xb1\x75"
            + push(refund_key) + b"\x68\xac")


def pay_script(key: PrivateKey) -> bytes:
    return b"\x00\x14" + RIPEMD160.new(sha256(key.public_key.format())).digest()


def with_witness(stripped: bytes, stack: tuple[bytes, ...]) -> bytes:
    """Insert the SegWit marker, flag and witness vector for one-input transactions."""
    witness = _compact_size(len(stack)) + b"".join(
        _compact_size(len(value)) + value for value in stack)
    return stripped[:4] + b"\x00\x01" + stripped[4:-4] + witness + stripped[-4:]


@dataclass(frozen=True)
class BitcoinSpend:
    outpoint: BitcoinInput
    amount: int
    script: bytes
    key: PrivateKey
    locktime: int

    @property
    def outputs(self) -> tuple[tuple[int, bytes], ...]:
        return ((self.amount - FEE, pay_script(self.key)),)

    def digest(self, spent_amount: int | None = None) -> bytes:
        return bitcoin_bip143_sighash(
            version=2, inputs=(self.outpoint,), input_index=0, script_code=self.script,
            input_amount=self.amount if spent_amount is None else spent_amount,
            outputs=self.outputs, locktime=self.locktime,
        )

    def wire(self, witness: bytes | None, spent_amount: int | None = None) -> bytes:
        if (self.locktime == 0) != (witness is not None):
            raise ValueError("claim requires a witness and refund requires nLockTime")
        signature = self.key.sign(self.digest(spent_amount), hasher=None) + b"\x01"
        branch = (b"",) if witness is None else (witness, b"\x01")
        stripped = bitcoin_like_transaction(
            version=2, inputs=(self.outpoint,), outputs=self.outputs, locktime=self.locktime,
        )
        return with_witness(stripped, (signature, *branch, self.script))

    def intent(self) -> dict:
        return {
            "digest_kind": "segwit-v0-bip143-sighash-all",
            "digest": self.digest().hex(), "funding_txid": self.outpoint.prev_txid[::-1].hex(),
            "funding_vout": self.outpoint.prev_vout, "funding_sats": self.amount,
            "witness_script": self.script.hex(), "sequence": self.outpoint.sequence,
            "nlocktime": self.locktime, "destination_script": self.outputs[0][1].hex(),
            "payout_sats": self.amount - FEE,
        }


class BitcoinRegtest:
    def __init__(self, port: int, data: Path, executable: str):
        self.url = f"http://127.0.0.1:{port}"
        self.cookie = data / "regtest" / ".cookie"
        self.executable = executable
        self.address = ""

    def call(self, method: str, params: list | None = None):
        authorization = base64.b64encode(self.cookie.read_bytes().strip()).decode("ascii")
        request = urllib.request.Request(
            self.url, headers={"Authorization": f"Basic {authorization}",
                               "Content-Type": "application/json"},
            data=json.dumps({"method": method, "params": params or [], "id": 1}).encode("ascii"),
        )
        try:
            response = urllib.request.urlopen(request, timeout=8)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            payload = json.loads(response.read(), parse_float=Decimal)
        if payload["error"] is not None:
            raise RuntimeError(f"Bitcoin RPC {method}: {payload['error']['message']}")
        return payload["result"]

    def initialize(self) -> None:
        if self.call("getblockchaininfo")["chain"] != "regtest":
            raise AssertionError("unexpected Bitcoin network")
        self.call("createwallet", ["oasis"])
        self.address = self.call("getnewaddress")
        self.mine(101)

    def mine(self, blocks: int) -> list[str]:
        return self.call("generatetoaddress", [blocks, self.address])

    def fund(self, expected_hashes: tuple[bytes, bytes]) -> tuple[dict, BitcoinSpend, BitcoinSpend]:
        height = self.call("getblockcount") + 10
        plans = []
        for index, expected_hash in enumerate(expected_hashes):
            claim, refund = PrivateKey(), PrivateKey()
            script = locked_script(expected_hash, claim.public_key.format(),
                                   refund.public_key.format(), height)
            address = self.call("decodescript", [script.hex()])["segwit"]["address"]
            amount = 100_000 * (index + 1)
            funding_txid = self.call("sendtoaddress", [address, str(Decimal(amount) / COIN)])
            raw = self.call("gettransaction", [funding_txid])["hex"]
            decoded = self.call("decoderawtransaction", [raw])
            script_pubkey = b"\x00\x20" + sha256(script)
            matches = [row["n"] for row in decoded["vout"]
                       if row["scriptPubKey"]["hex"] == script_pubkey.hex()
                       and row["value"] * COIN == amount]
            if len(matches) != 1:
                raise AssertionError("funding output not found")
            outpoint = BitcoinInput(bytes.fromhex(funding_txid)[::-1], matches[0],
                                    sequence=0xFFFFFFFF if index == 0 else 0xFFFFFFFE)
            plans.append(BitcoinSpend(outpoint, amount, script, claim if index == 0 else refund,
                                      0 if index == 0 else height))
        funding_block, = self.mine(1)
        for plan in plans:
            utxo = self.utxo(plan)
            if not utxo or utxo["confirmations"] < 1 or utxo["value"] * COIN != plan.amount:
                raise AssertionError("funding UTXO is not confirmed")
        context = {
            "network": "bitcoin-regtest", "context_id": REGTEST_CONTEXT_ID,
            "genesis": self.call("getblockhash", [0]), "funding_block": funding_block,
            "refund_height": height, "branches": [plan.intent() for plan in plans],
        }
        return context, *plans

    def utxo(self, plan: BitcoinSpend):
        return self.call("gettxout", [plan.outpoint.prev_txid[::-1].hex(), plan.outpoint.prev_vout])

    def require_mempool(self, wire: bytes, allowed: bool) -> str:
        result, = self.call("testmempoolaccept", [[wire.hex()]])
        if result["allowed"] is not allowed:
            raise AssertionError(f"unexpected Bitcoin mempool decision: {result}")
        return result.get("reject-reason", "")

    def confirm_spend(self, plan: BitcoinSpend, wire: bytes, witness: bytes | None) -> dict:
        self.require_mempool(wire, True)
        txid = self.call("sendrawtransaction", [wire.hex()])
        block, = self.mine(1)
        mined = self.call("getrawtransaction", [txid, True, block])
        spending_input, = mined["vin"]
        output, = mined["vout"]
        expected_stack = ("",) if witness is None else (witness.hex(), "01")
        if (mined["txid"] != txid or mined["confirmations"] < 1 or self.utxo(plan) is not None
                or spending_input["txid"] != plan.outpoint.prev_txid[::-1].hex()
                or spending_input["vout"] != plan.outpoint.prev_vout
                or spending_input["sequence"] != plan.outpoint.sequence
                or mined["locktime"] != plan.locktime
                or tuple(spending_input["txinwitness"][1:]) != (*expected_stack, plan.script.hex())
                or output["value"] * COIN != plan.amount - FEE
                or output["scriptPubKey"]["hex"] != plan.outputs[0][1].hex()):
            raise AssertionError("mined Bitcoin spend does not match intended payout")
        return {
            "txid": txid, "block": block, "confirmations": mined["confirmations"],
            "block_height": self.call("getblockheader", [block])["height"],
            "paid_sats": plan.amount - FEE, "fee_sats": FEE,
        }

    def settle(self, context: dict, claim: BitcoinSpend, refund: BitcoinSpend,
               extracted_witness: bytes) -> dict:
        bad_witness = bytes((extracted_witness[0] ^ 1,)) + extracted_witness[1:]
        wrong = self.require_mempool(claim.wire(bad_witness), False)
        wrong_amount = self.require_mempool(claim.wire(extracted_witness, claim.amount + 1), False)
        early_refund = self.require_mempool(refund.wire(None), False)
        if early_refund != "non-final":
            raise AssertionError("refund did not fail specifically at the lock-time check")
        paid = self.confirm_spend(claim, claim.wire(extracted_witness), extracted_witness)
        height = self.call("getblockcount")
        if height < context["refund_height"]:
            self.mine(context["refund_height"] - height)
        returned = self.confirm_spend(refund, refund.wire(None), None)
        return {
            "claim": paid, "refund": returned,
            "wrong_witness_reject_reason": wrong, "wrong_signed_amount_reject_reason": wrong_amount,
            "early_refund_reject_reason": early_refund,
            "extracted_witness_sha256": sha256(extracted_witness).hex(),
            "bitcoin_core_version": self.call("getnetworkinfo")["subversion"],
        }


@contextlib.contextmanager
def regtest(executable: str, port: int):
    with tempfile.TemporaryDirectory(prefix="oasis-bitcoin-regtest-") as directory:
        data = Path(directory)
        chain = BitcoinRegtest(port, data, executable)
        proc = subprocess.Popen(
            [executable, "-regtest", f"-datadir={data}", f"-rpcport={port}",
             "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
             "-listen=0", "-connect=0", "-dnsseed=0", "-discover=0",
             "-fallbackfee=0.00001000", "-server=1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("Bitcoin Core exited during regtest startup")
                try:
                    chain.call("getblockchaininfo")
                    break
                except (OSError, RuntimeError):
                    time.sleep(0.1)
            else:
                raise TimeoutError("Bitcoin Core regtest RPC did not start")
            chain.initialize()
            yield chain
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
