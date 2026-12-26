import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_public_testnet as preflight


NOW = 1_800_000_000
FUNDER = "0x" + "1" * 40


class PublicTestnetTests(unittest.TestCase):
    def setUp(self):
        self.finalized = {"hash": "0x" + "a" * 64, "number": "0x10", "timestamp": hex(NOW - 60)}
        self.blocks = {
            "0x0": {"hash": preflight.SEPOLIA_GENESIS, "number": "0x0"},
            "finalized": self.finalized,
            "0x10": dict(self.finalized),
        }
        self.eth = {"eth_chainId": hex(preflight.SEPOLIA_CHAIN_ID), "eth_getCode": "0x",
                    "eth_getBalance": hex(1000)}
        self.btc = {
            "getblockchaininfo": {"chain": "signet", "initialblockdownload": False,
                                  "blocks": 200_000, "time": NOW - 120, "bestblockhash": "b" * 64},
            "getwalletinfo": {"walletname": "wallet_test", "scanning": False, "private_keys_enabled": True},
            "listunspent": [{"safe": True, "solvable": True, "spendable": True, "confirmations": 2,
                             "amount": Decimal("0.00002000"), "txid": "c" * 64, "vout": 1}],
        }
        self.hashes = {0: preflight.SIGNET_GENESIS, preflight.SIGNET_CHECKPOINT_HEIGHT:
                       preflight.SIGNET_CHECKPOINT_HASH}

    def eth_rpc(self, method, params):
        if method == "eth_getBlockByNumber":
            return self.blocks[params[0]]
        if method in ("eth_getCode", "eth_getBalance"):
            self.assertEqual(params, [FUNDER, "0x10"])
        return self.eth[method]

    def btc_rpc(self, method, params):
        if method == "getblockhash":
            return self.hashes[params[0]]
        if method == "listunspent":
            self.assertEqual(params, [1, 9_999_999, [], False])
        return self.btc[method]

    def sepolia(self):
        return preflight.check_sepolia(self.eth_rpc, FUNDER, 1000, NOW, 3600)

    def signet(self):
        return preflight.check_signet(self.btc_rpc, "wallet_test", 2000, NOW, 3600)

    def test_readiness(self):
        self.assertEqual(self.sepolia()["genesis_hash"], preflight.SEPOLIA_GENESIS)
        self.assertEqual(self.sepolia()["finalized_balance_wei"], 1000)
        self.assertEqual(self.signet()["confirmed_spendable_sats"], 2000)

    def test_sepolia_rejects_wrong_network_and_stale_finality(self):
        self.eth["eth_chainId"] = "0x7a69"
        with self.assertRaisesRegex(ValueError, "not Sepolia"):
            self.sepolia()
        self.eth["eth_chainId"] = hex(preflight.SEPOLIA_CHAIN_ID)
        self.blocks["0x0"]["hash"] = "wrong"
        with self.assertRaisesRegex(ValueError, "genesis"):
            self.sepolia()
        self.blocks["0x0"]["hash"] = preflight.SEPOLIA_GENESIS
        self.finalized["timestamp"] = hex(NOW - 3601)
        with self.assertRaisesRegex(ValueError, "stale"):
            self.sepolia()

    def test_sepolia_rejects_insufficient_funding_and_changed_block(self):
        self.eth["eth_getBalance"] = hex(999)
        with self.assertRaisesRegex(ValueError, "minimum"):
            self.sepolia()
        self.eth["eth_getBalance"] = hex(1000)
        self.blocks["0x10"]["hash"] = "0x" + "b" * 64
        with self.assertRaisesRegex(ValueError, "changed"):
            self.sepolia()

    def test_signet_rejects_unsynced_wrong_checkpoint_and_unsafe_funds(self):
        chain = self.btc["getblockchaininfo"]
        chain["initialblockdownload"] = True
        with self.assertRaisesRegex(ValueError, "synchronized"):
            self.signet()
        chain["initialblockdownload"] = False
        self.hashes[preflight.SIGNET_CHECKPOINT_HEIGHT] = "wrong"
        with self.assertRaisesRegex(ValueError, "checkpoint"):
            self.signet()
        self.hashes[preflight.SIGNET_CHECKPOINT_HEIGHT] = preflight.SIGNET_CHECKPOINT_HASH
        self.btc["listunspent"][0]["safe"] = False
        with self.assertRaisesRegex(ValueError, "minimum"):
            self.signet()

    def test_rpc_disallows_writes_and_hides_transport_and_provider_errors(self):
        rpc = preflight.ReadOnlyRPC("https://example.invalid/token", preflight.SEPOLIA_METHODS, b"user:secret")
        rpc.opener = Mock()
        with self.assertRaisesRegex(ValueError, "allowlist"):
            rpc("eth_sendRawTransaction", ["secret"])
        rpc.opener.open.assert_not_called()
        rpc.opener.open.side_effect = OSError("https://example.invalid/token user:secret")
        with self.assertRaisesRegex(ValueError, "^eth_chainId: RPC transport or decoding failed$"):
            rpc("eth_chainId", [])
        rpc.opener.open.side_effect = None
        rpc.opener.open.return_value = io.BytesIO(b'{"id":1,"error":{"message":"secret"}}')
        with self.assertRaisesRegex(ValueError, "^eth_chainId: RPC returned an error or invalid response$"):
            rpc("eth_chainId", [])

    def test_rpc_urls_disallow_remote_http_userinfo_and_controls(self):
        for url in ("http://example.invalid", "https://user:secret@example.invalid",
                    "https://example.invalid/\ttoken", "https://example.invalid:0"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                preflight.testnet_url(url)
        self.assertEqual(preflight.testnet_url("http://127.0.0.1:8545"), "http://127.0.0.1:8545")
        self.assertIsNone(preflight.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid"))

    def test_cli_report_and_malformed_provider_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            url, cookie, out = (root / name for name in ("url", "cookie", "report.json"))
            url.write_text("https://example.invalid/private-token\n")
            cookie.write_text("user:private-cookie\n")
            argv = ["check_public_testnet.py", "--sepolia-rpc-url-file", str(url),
                    "--sepolia-funder", FUNDER, "--min-sepolia-wei", "1000", "--signet-cookie",
                    str(cookie), "--signet-wallet", "wallet_test", "--min-signet-sats", "2000",
                    "--out", str(out)]
            with patch.object(sys, "argv", argv), patch.object(preflight.time, "time", return_value=NOW):
                with patch.object(preflight, "ReadOnlyRPC", side_effect=[self.eth_rpc, self.btc_rpc]):
                    with redirect_stdout(io.StringIO()):
                        self.assertEqual(preflight.main(), 0)
                report = json.loads(out.read_text())
                self.assertEqual(report["transactions_sent"], 0)
                self.assertIs(report["public_swap_executed"], False)
                self.assertNotIn("private-", out.read_text())
                out.unlink()
                self.eth["eth_chainId"] = "private-token"
                with patch.object(preflight, "ReadOnlyRPC", side_effect=[self.eth_rpc, self.btc_rpc]):
                    with redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit) as exit_:
                        preflight.main()
                self.assertEqual(exit_.exception.code, 1)
                self.assertNotIn("private-", stderr.getvalue())
                self.assertFalse(out.exists())
