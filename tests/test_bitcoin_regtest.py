import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "src")]


@unittest.skipUnless(importlib.util.find_spec("coincurve"), "optional Bitcoin adapter dependency")
class BitcoinRegtestTests(unittest.TestCase):
    def test_height_is_a_positive_script_number(self):
        from bitcoin_regtest import script_number

        self.assertEqual(script_number(16), b"\x60")
        self.assertEqual(script_number(127), b"\x01\x7f")
        self.assertEqual(script_number(128), b"\x02\x80\x00")
        with self.assertRaises(ValueError):
            script_number(500_000_000)

    def test_wire_carries_bip143_signature_and_correct_branch_selector(self):
        from bitcoin_regtest import BitcoinSpend, locked_script, pay_script, sha256
        from coincurve import PrivateKey
        from preparation_context import BitcoinInput, bitcoin_like_transaction

        claim = PrivateKey.from_int(1)
        refund = PrivateKey.from_int(2)
        witness = bytes(range(32))
        script = locked_script(sha256(witness), claim.public_key.format(),
                               refund.public_key.format(), 128)
        self.assertEqual(pay_script(claim).hex(), "0014751e76e8199196d454941c45d1b3a323f1433bd6")
        for key, height in ((claim, 0), (refund, 128)):
            with self.subTest(height=height):
                unlock = witness if height == 0 else None
                plan = BitcoinSpend(
                    BitcoinInput(bytes(32), 0, sequence=0xFFFFFFFE if height else 0xFFFFFFFF),
                    100_000, script, key, height,
                )
                wire = plan.wire(unlock)
                stripped = bitcoin_like_transaction(version=2, inputs=(plan.outpoint,),
                                                      outputs=plan.outputs, locktime=height)
                self.assertEqual(wire[:6], stripped[:4] + b"\x00\x01")
                self.assertEqual(wire[-4:], stripped[-4:])
                stack = wire[len(stripped) - 2:-4]
                signature = stack[2:2 + stack[1]]
                self.assertEqual(signature[-1], 1)
                self.assertTrue(key.public_key.verify(signature[:-1], plan.digest(), hasher=None))
                self.assertFalse(key.public_key.verify(signature[:-1], plan.digest(100_001), hasher=None))
                branch = b"\x20" + witness + b"\x01\x01" if height == 0 else b"\x00"
                self.assertEqual(stack[0], 4 if height == 0 else 3)
                self.assertEqual(stack[2 + stack[1]:], branch + bytes((len(script),)) + script)
                with self.assertRaises(ValueError):
                    plan.wire(None if height == 0 else witness)


if __name__ == "__main__":
    unittest.main()
