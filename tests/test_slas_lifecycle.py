import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


@unittest.skipUnless(importlib.util.find_spec("coincurve") and importlib.util.find_spec("Crypto"),
                     "optional SLAS reconstruction dependencies")
class SlasLifecycleTests(unittest.TestCase):
    def test_ledger_uses_the_same_joint_key_and_enforces_a_single_terminal_spend(self):
        from run_slas_lifecycle_study import Ledger, Q, asset_for, point, sign

        first, second = 17, 23
        asset = asset_for(b"\x01" * 32, 0, 0, point(first), point(second))
        joint = (first + second) % Q
        ledger = Ledger((asset,), 10)
        self.assertFalse(ledger.fund(0, sign(second, asset.freeze)))
        self.assertTrue(ledger.fund(0, sign(first, asset.freeze)))
        self.assertFalse(ledger.settle(0, sign(first, asset.swap), tick=1, refund=False))
        swap, refund = sign(joint, asset.swap), sign(joint, asset.refund)
        self.assertFalse(ledger.settle(0, refund, tick=9, refund=True))
        self.assertFalse(ledger.settle(0, swap, tick=10, refund=False))
        self.assertFalse(ledger.settle(0, swap, tick=10, refund=True))
        self.assertTrue(ledger.settle(0, refund, tick=10, refund=True))
        self.assertFalse(ledger.settle(0, refund, tick=11, refund=True))
        self.assertEqual(ledger.paid, [asset.amount, 0])
