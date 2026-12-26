import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
DEPS = all(importlib.util.find_spec(m) for m in ("coincurve", "eth_abi", "eth_account", "Crypto"))
BITCOIND = shutil.which(os.environ.get("BITCOIND", "bitcoind"))
ANVIL = shutil.which("anvil")
SOLC = shutil.which(os.environ.get("SOLC", "solc"))
NATIVE = ROOT / "vendor" / "paraswap" / "two-party computation" / "bin" / "host_cycle_tool"


@unittest.skipUnless(DEPS, "optional two-ledger dependencies")
class TwoLedgerPreparationTests(unittest.TestCase):
    def test_private_files_are_exclusive_and_refuse_broad_permissions(self):
        from prepare_two_ledger_swap import private_input, write_private

        with self.assertRaisesRegex(ValueError, "outside the artifact"):
            write_private(ROOT / "rejected-private-test.bin", b"\x01")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "private.bin"
            write_private(target, b"\xf0" * 32)
            self.assertEqual(private_input(target, 32), b"\xf0" * 32)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                write_private(target, b"other")
            target.chmod(0o640)
            with self.assertRaisesRegex(ValueError, "accessible only to its owner"):
                private_input(target, 32)
            alias = Path(tmp) / "alias"
            alias.symlink_to(target)
            with self.assertRaises(OSError):
                private_input(alias, 32)

    def test_public_signer_rejects_local_chain_plan(self):
        from check_public_testnet import SEPOLIA_CHAIN_ID, SEPOLIA_GENESIS, SIGNET_GENESIS
        from prepare_two_ledger_swap import SIGNET_CONTEXT_ID, require_testnet_plan

        eth = {"chain_id": 31337, "genesis_hash": SEPOLIA_GENESIS}
        btc = {"context_id": SIGNET_CONTEXT_ID, "genesis_hash": SIGNET_GENESIS}
        plan = {"preparation": {"ethereum": eth, "bitcoin": btc}}
        with self.assertRaisesRegex(ValueError, "not for Signet and Sepolia"):
            require_testnet_plan(plan)
        eth["chain_id"] = SEPOLIA_CHAIN_ID
        self.assertEqual(require_testnet_plan(plan), (eth, btc))

    @unittest.skipUnless(BITCOIND and ANVIL and SOLC and NATIVE.is_file(),
                         "build native code and set SOLC/BITCOIND for the isolated two-ledger test")
    def test_staged_anvil_regtest_swap(self):
        from assemble_signet_swap_spend import prepare_claim
        from bitcoin_regtest import COIN, REGTEST_CONTEXT_ID, regtest
        from prepare_two_ledger_swap import (
            AccountLock, admit_account_lock, claim_calldata, extract_linked_witness, prepare,
        )
        from public_chain_finality import check_sepolia_inclusion, check_signet_inclusion
        from run_anvil_e2e import CHAIN_ID, free_port, rpc, sha256_file, wait_for_rpc
        from run_anvil_oasis_escrow import LocalChain, compile_contract
        from signet_swap_intents import FundedLock, PrivateKey, check_funding, sha256
        from stage_two_ledger_claim import STAGE_SCHEMA, check_deposit, observe_claim
        from verify_two_ledger_swap import verify_bitcoin_claim, verify_settlement

        witness = (53).to_bytes(32, "big")
        user, owner = PrivateKey.from_int(59), PrivateKey.from_int(61)
        with regtest(BITCOIND, free_port()) as bitcoin:
            lock = FundedLock(
                funding_sats=120_000, witness_sha256=sha256(witness).hex(),
                claim_public_key=user.public_key.format().hex(), refund_public_key=owner.public_key.format().hex(),
                refund_height=bitcoin.call("getblockcount") + 12, claim_fee_sats=1000, refund_fee_sats=1000,
                funding_txid="0" * 64, funding_vout=0,
            )
            draft = lock.funding_intent()
            address = bitcoin.call("decodescript", [draft["witness_script"]])["segwit"]["address"]
            txid = bitcoin.call("sendtoaddress", [address, "0.00120000"])
            raw = bitcoin.call("gettransaction", [txid])["hex"]
            vout, = [out["n"] for out in bitcoin.call("decoderawtransaction", [raw])["vout"]
                     if out["scriptPubKey"]["hex"] == draft["funding_script_pubkey"]]
            btc_block, _ = bitcoin.mine(2)
            lock = replace(lock, funding_txid=txid, funding_vout=vout)
            funding, claim, _ = check_funding(bitcoin.call, lock, btc_block, confirmations=2,
                                               refund_headroom_blocks=10)
            port = free_port()
            url = f"http://127.0.0.1:{port}"
            with subprocess.Popen(
                [ANVIL, "--host", "127.0.0.1", "--port", str(port), "--chain-id", str(CHAIN_ID),
                 "--accounts", "2", "--silent"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ) as proc:
                try:
                    wait_for_rpc(url, proc)
                    chain = LocalChain(url)
                    call = lambda method, params: rpc(url, method, params)
                    deployed = chain.send(None, compile_contract(SOLC))
                    address = deployed["contractAddress"]
                    recipient = call("eth_accounts", [])[1]
                    call("anvil_mine", ["0x41"])
                    now = int(time.time())
                    ctx = admit_account_lock(
                        call, CHAIN_ID, AccountLock(address, chain.sender, recipient, 100_000, now + 3600),
                        compile_contract(SOLC, runtime=True), now, 1800,
                    )
                    plan, handoff = prepare(ctx, funding, lock, witness, bitcoin_context_id=REGTEST_CONTEXT_ID,
                                            bitcoin_genesis=bitcoin.call("getblockhash", [0]))
                    self.assertEqual(plan["ordered_intents"][1]["digest"], claim.digest().hex())
                    self.assertEqual(plan["native"]["verified_items"], 5)
                    with self.assertRaisesRegex(ValueError, "private handoff"):
                        claim_calldata(plan, bytes(len(handoff)), witness)
                    with self.assertRaisesRegex(ValueError, "prepared context"):
                        claim_calldata({**plan, "hprep": "00" * 32}, handoff, witness)
                    fund = plan["ethereum_funding_call"]
                    funded = chain.send(fund["to"], bytes.fromhex(fund["input"][2:]), fund["value_wei"])
                    with self.assertRaisesRegex(ValueError, "not finalized"):
                        check_deposit(call, plan, funded["transactionHash"])
                    call("anvil_mine", ["0x41"])
                    _, deposit_order = check_deposit(call, plan, funded["transactionHash"])
                    before = chain.balance(ctx["recipient"])
                    evm_claim = chain.send(ctx["contract"], claim_calldata(plan, handoff, witness))
                    self.assertEqual(chain.balance(ctx["recipient"]) - before, ctx["value_wei"])
                    call("anvil_mine", ["0x41"])
                    tx = call("eth_getTransactionByHash", [evm_claim["transactionHash"]])
                    inclusion = check_sepolia_inclusion(call, tx["hash"])
                    self.assertIsNotNone(inclusion)
                    self.assertEqual(tx["to"].lower(), ctx["contract"].lower())
                    mined_input = bytes.fromhex(tx["input"][2:])
                    _, extracted = observe_claim(call, plan, handoff, deposit_order, tx["hash"])
                    with self.assertRaisesRegex(ValueError, "differs from"):
                        check_deposit(call, plan, tx["hash"])
                    self.assertEqual(sha256(extracted).hex(), lock.witness_sha256)
                    with self.assertRaisesRegex(ValueError, "not bound"):
                        extract_linked_witness(plan, handoff, b"\0" + mined_input[1:])
                    observation = {
                        "schema": STAGE_SCHEMA, "stage": "observe", "hprep": plan["hprep"],
                        "sepolia_claim": inclusion, "signet_claim_intent": plan["ordered_intents"][1],
                        "signet_claim_witness_hex": extracted.hex(),
                    }
                    with self.assertRaisesRegex(ValueError, "matching observed-claim"):
                        prepare_claim(plan, handoff, user, {**observation, "hprep": "00" * 32})
                    with self.assertRaisesRegex(ValueError, "hashlock"):
                        prepare_claim(plan, handoff, user, {**observation, "signet_claim_witness_hex": "00" * 32})
                    intent, wire = prepare_claim(plan, handoff, user, observation)
                    bitcoin.require_mempool(wire, True)
                    paid = bitcoin.call("sendrawtransaction", [wire.hex()])
                    block, _ = bitcoin.mine(2)
                    signed_tx = bitcoin.call("getrawtransaction", [paid, True, block])
                    self.assertEqual(signed_tx["vout"][0]["value"] * COIN, claim.outputs[0][0])
                    self.assertEqual(paid, intent["txid"])
                    self.assertEqual(signed_tx["vin"][0]["txinwitness"][1], extracted.hex())
                    bitcoin_inclusion = check_signet_inclusion(bitcoin.call, paid, block, 2)
                    self.assertIsNotNone(bitcoin_inclusion)
                    settlement = verify_settlement(call, bitcoin.call, plan, handoff, funded["transactionHash"],
                                                   evm_claim["transactionHash"], block, 2)
                    self.assertEqual(settlement["bitcoin"]["paid_sats"], claim.outputs[0][0])
                    self.assertEqual(settlement["linked_witness_sha256"], sha256(extracted).hex())

                    def tampered(method, params):
                        response = bitcoin.call(method, params)
                        if method == "getrawtransaction" and params[0] == paid:
                            response["vin"][0]["txinwitness"][1] = "00" * 32
                        return response

                    with self.assertRaisesRegex(ValueError, "witness does not match"):
                        verify_bitcoin_claim(tampered, plan["preparation"]["bitcoin"], extracted, block, 2)
                    evidence = os.environ.get("OASIS_STAGED_LOCAL_EVIDENCE")
                    if evidence:
                        tool_provenance = {}
                        for name, executable in (("anvil", ANVIL), ("bitcoind", BITCOIND), ("solc", SOLC)):
                            path = Path(executable)
                            tool_provenance[name] = {
                                "executable_sha256": sha256_file(path),
                                "version": subprocess.check_output([str(path), "--version"], text=True,
                                                                   timeout=10).splitlines()[0],
                            }
                        with Path(evidence).open("x", encoding="utf-8") as output:
                            json.dump({
                                "schema": "oasis-two-ledger-staged-local-v1",
                                "public_testnet": False, "preparation_plan": plan,
                                "ethereum_funding_txid": funded["transactionHash"],
                                "ethereum_claim": inclusion, "bitcoin_claim": bitcoin_inclusion,
                                "derived_witness_sha256": sha256(extracted).hex(),
                                "verified_settlement": settlement,
                                "source_manifest_sha256": sha256_file(ROOT / "SOURCE_SHA256SUMS.txt"),
                                "integration_test_sha256": sha256_file(Path(__file__)),
                                "tool_provenance": tool_provenance,
                            }, output, indent=2)
                            output.write("\n")
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
