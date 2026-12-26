import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


@unittest.skipUnless(
    all(importlib.util.find_spec(module) for module in ("coincurve", "eth_abi", "eth_account")),
    "optional Anvil adapter dependencies are not installed",
)
class AnvilOasisEscrowTests(unittest.TestCase):
    def test_relic_parity_is_converted_before_evm_recovery(self):
        from run_anvil_oasis_escrow import point, relic_point
        from verify_independent_oracle import Point, encode_compressed

        sec1 = point(2).format()
        native = encode_compressed(Point(*point(2).point()))
        self.assertNotEqual(native[0], sec1[0])
        self.assertEqual(native[1:], sec1[1:])
        self.assertEqual(relic_point(native).format(), sec1)

    def test_adapted_proof_keeps_exact_intent_and_witness(self):
        from run_anvil_oasis_escrow import point, proof
        from run_native_handoff import HANDOFF_HEADER_BYTES
        from verify_independent_oracle import GROUP_ORDER, Point, encode_compressed

        digest, wrong = b"\x42" * 32, b"\x43" * 32
        witness = 3
        joint_secret = 2
        r = 17
        x, y = point(r).point()
        e = int.from_bytes(hashlib.sha256(digest + x.to_bytes(32, "big")).digest(),
                           "big") % GROUP_ORDER
        adapted = (r - e * joint_secret) % GROUP_ORDER
        pre = (adapted - witness) % GROUP_ORDER
        native_point = lambda scalar: encode_compressed(Point(*point(scalar).point()))
        handoff = (bytes(HANDOFF_HEADER_BYTES) + digest + bytes(32)
                   + native_point(witness) + native_point(joint_secret)
                   + e.to_bytes(32, "big") + pre.to_bytes(32, "big"))
        self.assertEqual(proof(handoff, 0, witness.to_bytes(32, "big"), digest),
                         (e, adapted, x, y, pre))
        with self.assertRaisesRegex(AssertionError, "differs from Preparation"):
            proof(handoff, 0, witness.to_bytes(32, "big"), wrong)
        with self.assertRaisesRegex(AssertionError, "differs from Preparation"):
            proof(handoff, 0, (witness + 1).to_bytes(32, "big"), digest)


if __name__ == "__main__":
    unittest.main()
