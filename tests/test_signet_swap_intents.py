import importlib.util
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
from dataclasses import asdict, replace
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
HAS_CHAIN_DEPS = importlib.util.find_spec("coincurve") and importlib.util.find_spec("Crypto")
BITCOIND = shutil.which(os.environ.get("BITCOIND", "bitcoind"))


@unittest.skipUnless(HAS_CHAIN_DEPS, "optional Bitcoin adapter dependencies")
class SignetSwapIntentsTests(unittest.TestCase):
    def setUp(self):
        import signet_swap_intents as si

        self.s = si
        self.claim_key, self.refund_key = si.PrivateKey.from_int(41), si.PrivateKey.from_int(43)
        self.witness = bytes(range(32))
        self.block_hash, self.tip_hash = "a" * 64, "b" * 64
        self.lock = si.FundedLock(
            funding_txid="12" * 32, funding_vout=3, funding_sats=120_000,
            witness_sha256=si.sha256(self.witness).hex(), claim_public_key=self.claim_key.public_key.format().hex(),
            refund_public_key=self.refund_key.public_key.format().hex(), refund_height=200,
            claim_fee_sats=400, refund_fee_sats=500,
        )
        self.claim, self.refund = self.lock.branches()
        self.tip = 123
        self.hashes = {122: self.block_hash, self.tip: self.tip_hash}
        self.utxo = {
            "value": Decimal("0.00120000"), "coinbase": False, "confirmations": 2, "bestblock": self.tip_hash,
            "scriptPubKey": {"hex": "0020" + si.sha256(self.claim.witness_script).hex()},
        }

    def rpc(self, method, params):
        self.assertIn(method, self.s.P2WSH_SWAP_METHODS)
        if method == "getblock":
            self.assertEqual(params, [self.block_hash, 1])
            return {"hash": self.block_hash, "height": 122, "confirmations": 2, "tx": [self.lock.funding_txid]}
        if method == "getblockcount":
            return self.tip
        if method == "getblockhash":
            return self.hashes[params[0]]
        self.assertEqual(params, [self.lock.funding_txid, self.lock.funding_vout, True])
        return self.utxo

    def checked(self, headroom=6):
        return self.s.check_funding(self.rpc, self.lock, self.block_hash,
                                    confirmations=2, refund_headroom_blocks=headroom)

    def test_both_signatures_bound_to_same_outpoint_and_distinct_branches(self):
        report, claim, refund = self.checked()
        self.assertEqual(claim.outpoint.prev_txid, refund.outpoint.prev_txid)
        self.assertEqual(claim.outpoint.prev_vout, refund.outpoint.prev_vout)
        self.assertEqual(report["funding_inclusion"]["txid"], self.lock.funding_txid)
        self.assertEqual(report["refund_headroom_blocks"], 77)
        self.assertNotEqual(claim.digest(), refund.digest())
        self.assertNotEqual(claim.intent()["txid"], refund.intent()["txid"])
        self.assertIn(self.witness, claim.sign(self.claim_key, self.witness))
        self.assertNotIn(self.witness, refund.sign(self.refund_key, None))
        with self.assertRaisesRegex(ValueError, "hashlock"):
            claim.sign(self.claim_key, b"\xff" * 32)
        with self.assertRaisesRegex(ValueError, "wrong signing key"):
            refund.sign(self.claim_key, None)
        wrong = self.claim_key.sign(replace(claim, amount=claim.amount - 1).digest(), hasher=None) + b"\x01"
        with self.assertRaisesRegex(ValueError, "does not authorize"):
            claim.assemble(wrong, self.witness)

    def test_rejects_wrong_amount_script_reorg_and_short_headroom(self):
        self.utxo["value"] += Decimal("0.00000001")
        with self.assertRaisesRegex(ValueError, "amount or P2WSH"):
            self.checked()
        self.utxo["value"] -= Decimal("0.00000001")
        script = self.utxo["scriptPubKey"]["hex"]
        self.utxo["scriptPubKey"]["hex"] = "0020" + "0" * 64
        with self.assertRaisesRegex(ValueError, "amount or P2WSH"):
            self.checked()
        self.utxo["scriptPubKey"]["hex"] = script
        self.utxo["bestblock"] = "d" * 64
        with self.assertRaisesRegex(ValueError, "changed"):
            self.checked()
        self.utxo["bestblock"] = self.tip_hash
        with self.assertRaisesRegex(ValueError, "insufficient blocks"):
            self.checked(78)
        self.utxo = None
        with self.assertRaisesRegex(ValueError, "missing, spent"):
            self.checked()

    def test_draft_is_offline_and_matches_funded_script(self):
        terms = asdict(self.lock)
        del terms["funding_txid"], terms["funding_vout"]
        with tempfile.TemporaryDirectory() as root:
            spec, out = Path(root) / "terms.json", Path(root) / "draft.json"
            spec.write_text(json.dumps(terms))
            argv = ["signet_swap_intents.py", "--draft", "--lock-spec", str(spec), "--out", str(out)]
            with patch.object(sys, "argv", argv), patch.object(self.s, "ReadOnlyRPC") as rpc:
                self.assertEqual(self.s.main(), 0)
            rpc.assert_not_called()
            report = json.loads(out.read_text())
            self.assertEqual(report["transactions_sent"], 0)
            self.assertEqual(report["witness_script"], self.claim.witness_script.hex())
            self.assertEqual(report["funding_script_pubkey"], self.utxo["scriptPubKey"]["hex"])

    @unittest.skipUnless(BITCOIND, "set BITCOIND to run the isolated Bitcoin Core regtest")
    def test_real_regtest_chain_enforces_refund_and_single_spend(self):
        from bitcoin_regtest import regtest

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with regtest(BITCOIND, port) as chain:
            lock = replace(self.lock, refund_height=chain.call("getblockcount") + 10)
            claim, _ = lock.branches()
            funding_address = chain.call("decodescript", [claim.witness_script.hex()])["segwit"]["address"]
            txid = chain.call("sendtoaddress", [funding_address, "0.00120000"])
            raw = chain.call("gettransaction", [txid])["hex"]
            vout, = [o["n"] for o in chain.call("decoderawtransaction", [raw])["vout"]
                     if o["scriptPubKey"]["hex"] == "0020" + self.s.sha256(claim.witness_script).hex()]
            funding, _ = chain.mine(2)
            lock = replace(lock, funding_txid=txid, funding_vout=vout)
            _, claim, refund = self.s.check_funding(chain.call, lock, funding, confirmations=2,
                                                    refund_headroom_blocks=8)
            refund_intent, signed_refund = self.s.prepare_refund(lock, self.refund_key)
            signed_claim = claim.sign(self.claim_key, self.witness)
            chain.require_mempool(signed_claim, True)
            self.assertEqual(chain.require_mempool(signed_refund, False), "non-final")
            chain.mine(refund.locktime - chain.call("getblockcount"))
            chain.require_mempool(signed_refund, True)
            refund_txid = chain.call("sendrawtransaction", [signed_refund.hex()])
            self.assertEqual(refund_txid, refund_intent["txid"])
            block, = chain.mine(1)
            mined = chain.call("getrawtransaction", [refund_txid, True, block])
            self.assertEqual(mined["vin"][0]["txid"], claim.outpoint.prev_txid[::-1].hex())
            self.assertEqual(mined["vout"][0]["value"] * self.s.COIN, refund.outputs[0][0])
            chain.require_mempool(signed_claim, False)
            self.assertIsNone(chain.call("gettxout", [txid, vout, True]))
