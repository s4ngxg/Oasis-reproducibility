import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import public_chain_finality as chain
from check_public_testnet import SEPOLIA_CHAIN_ID, SIGNET_CHECKPOINT_HASH, SIGNET_CHECKPOINT_HEIGHT


ETH_TX = "0x" + "1" * 64
ETH_BLOCK = "0x" + "2" * 64
ETH_FINALIZED = "0x" + "3" * 64
BTC_TX = "4" * 64
BTC_BLOCK = "5" * 64


class PublicChainFinalityTests(unittest.TestCase):
    def setUp(self):
        self.receipt = {
            "transactionHash": ETH_TX, "blockHash": ETH_BLOCK, "blockNumber": "0x20", "status": "0x1",
        }
        self.blocks = {
            "0x20": {"number": "0x20", "hash": ETH_BLOCK, "timestamp": "0x1000", "transactions": [ETH_TX]},
            "finalized": {"number": "0x25", "hash": ETH_FINALIZED},
        }
        self.btc = {
            "getblock": {"hash": BTC_BLOCK, "height": 170_000, "confirmations": 6, "tx": [BTC_TX]},
            "getblockcount": 170_005, "getblockhash": BTC_BLOCK,
        }

    def sepolia(self, method, params):
        self.assertIn(method, chain.SEPOLIA_SETTLEMENT_METHODS)
        if method == "eth_getTransactionReceipt":
            self.assertEqual(params, [ETH_TX])
            return self.receipt
        self.assertIs(params[1], False)
        return self.blocks[params[0]]

    def signet(self, method, params):
        self.assertIn(method, chain.SIGNET_SETTLEMENT_METHODS)
        if method == "getblock":
            self.assertEqual(params, [BTC_BLOCK, 1])
        elif method == "getblockhash":
            self.assertEqual(params, [170_000])
        return self.btc[method]

    def test_sepolia_requires_finalized_active_block(self):
        self.assertEqual(chain.check_sepolia_inclusion(self.sepolia, ETH_TX), {
            "txid": ETH_TX, "block_hash": ETH_BLOCK, "block_height": 32, "block_timestamp": 4096,
            "finalized_block_hash": ETH_FINALIZED, "finalized_height": 37,
        })
        self.blocks["finalized"]["number"] = "0x1f"
        self.assertIsNone(chain.check_sepolia_inclusion(self.sepolia, ETH_TX))
        self.blocks["finalized"]["number"] = "0x25"
        self.blocks["0x20"]["hash"] = "0x" + "7" * 64
        self.assertIsNone(chain.check_sepolia_inclusion(self.sepolia, ETH_TX))
        self.receipt = None
        self.assertIsNone(chain.check_sepolia_inclusion(self.sepolia, ETH_TX))

    def test_sepolia_does_not_accept_revert_or_malformed_evidence(self):
        self.receipt["status"] = "0x0"
        with self.assertRaisesRegex(ValueError, "reverted"):
            chain.check_sepolia_inclusion(self.sepolia, ETH_TX)
        self.receipt["status"] = "0x1"
        self.blocks["0x20"]["transactions"] = []
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            chain.check_sepolia_inclusion(self.sepolia, ETH_TX)
        self.receipt["blockNumber"] = "0x020"
        with self.assertRaisesRegex(ValueError, "quantity"):
            chain.check_sepolia_inclusion(self.sepolia, ETH_TX)

    def test_signet_requires_requested_depth_and_active_block(self):
        evidence = chain.check_signet_inclusion(self.signet, BTC_TX, BTC_BLOCK, 6)
        self.assertEqual(evidence["confirmations"], 6)
        self.assertEqual(evidence["block_height"], 170_000)
        self.btc["getblockcount"] -= 1
        self.assertIsNone(chain.check_signet_inclusion(self.signet, BTC_TX, BTC_BLOCK, 6))
        self.btc["getblockcount"] += 1
        self.btc["getblockhash"] = "6" * 64
        self.assertIsNone(chain.check_signet_inclusion(self.signet, BTC_TX, BTC_BLOCK, 6))
        self.btc["getblockhash"] = BTC_BLOCK
        self.btc["getblock"]["confirmations"] = -1
        self.assertIsNone(chain.check_signet_inclusion(self.signet, BTC_TX, BTC_BLOCK, 6))
        self.btc["getblock"]["confirmations"] = 6
        self.btc["getblock"]["tx"] = []
        with self.assertRaisesRegex(ValueError, "does not contain"):
            chain.check_signet_inclusion(self.signet, BTC_TX, BTC_BLOCK, 6)

    def test_polls_pending_without_resubmitting(self):
        check = Mock(side_effect=[None, {"txid": BTC_TX}])
        with patch.object(chain.time, "monotonic", side_effect=[100, 100, 101, 104]), \
                patch.object(chain.time, "sleep") as sleep:
            self.assertEqual(chain.wait_for_inclusion(check, timeout_seconds=10, poll_seconds=3),
                             {"txid": BTC_TX})
        sleep.assert_called_once_with(3)
        self.assertEqual(check.call_count, 2)
        with patch.object(chain.time, "monotonic", side_effect=[100, 100, 110, 110]), \
                patch.object(chain.time, "sleep") as sleep:
            with self.assertRaises(TimeoutError):
                chain.wait_for_inclusion(lambda: None, timeout_seconds=10, poll_seconds=3)
        sleep.assert_not_called()

    def test_cli_verifies_networks_and_writes_only_confirmed_inclusions(self):
        now = 1_800_000_000

        def eth(method, params):
            if method == "eth_chainId":
                return hex(SEPOLIA_CHAIN_ID)
            if method == "eth_getBlockByNumber" and params == ["0x0", False]:
                return {"hash": chain.SEPOLIA_GENESIS, "number": "0x0"}
            return self.sepolia(method, params)

        def btc(method, params):
            if method == "getblockchaininfo":
                return {"chain": "signet", "blocks": 170_005, "initialblockdownload": False,
                        "bestblockhash": "6" * 64, "time": now - 120}
            if method == "getblockhash":
                if params == [0]:
                    return chain.SIGNET_GENESIS
                if params == [SIGNET_CHECKPOINT_HEIGHT]:
                    return SIGNET_CHECKPOINT_HASH
            return self.signet(method, params)

        with tempfile.TemporaryDirectory() as tmp:
            url, cookie, out = (Path(tmp) / name for name in ("url", "cookie", "report.json"))
            url.write_text("https://example.invalid/secret-testnet-url\n")
            cookie.write_text("user:secret-cookie\n")
            argv = ["public_chain_finality.py", "--sepolia-rpc-url-file", str(url),
                    "--sepolia-txid", ETH_TX, "--signet-cookie", str(cookie), "--signet-txid", BTC_TX,
                    "--signet-block-hash", BTC_BLOCK, "--min-signet-confirmations", "6", "--out", str(out)]
            with patch.object(sys, "argv", argv), patch.object(chain.time, "time", return_value=now):
                with patch.object(chain, "ReadOnlyRPC", side_effect=[eth, btc]) as rpc:
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(chain.main(), 0)
                    self.assertEqual(rpc.call_args_list[1].args[0], "http://127.0.0.1:38332")
                report = json.loads(out.read_text())
                self.assertEqual(report["transactions_sent"], 0)
                self.assertIs(report["swap_verified"], False)
                self.assertEqual(report["signet"]["confirmations"], 6)
                self.assertNotIn("secret-", out.read_text())
                out.unlink()
                self.btc["getblockcount"] -= 1
                with patch.object(chain, "ReadOnlyRPC", side_effect=[eth, btc]), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as exit_:
                        chain.main()
                self.assertEqual(exit_.exception.code, 1)
                self.assertFalse(out.exists())
