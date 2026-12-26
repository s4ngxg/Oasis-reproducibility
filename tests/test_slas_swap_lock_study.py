import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from run_slas_swap_lock_study import parse_slas, parse_slas_swap


class SlasSwapLockTests(unittest.TestCase):
    def test_figure_nine_uses_asymmetric_groups_and_two_frames(self):
        client = parse_slas("SLAS_SWAP_LOCK\tclient\t5\t2\t100\t200\t582\t194\t262", "client", 5)
        server = parse_slas("SLAS_SWAP_LOCK\tserver\t5\t3\t100\t200\t194\t582\t262", "server", 5)
        self.assertEqual(client["verified_items"] + server["verified_items"], 5)
        self.assertEqual(client["sent_bytes"], server["received_bytes"])
        self.assertEqual(client["received_bytes"], server["sent_bytes"])
        self.assertEqual(client["sent_frames"] + server["sent_frames"], 2)
        self.assertEqual(client["public_setup_and_swap_lock_ns"], 200)

    def test_rejects_incorrect_roles_frame_lengths_and_measurements(self):
        fixtures = (
            "SLAS_SWAP_LOCK\tclient\t5\t3\t100\t200\t582\t194\t262",
            "SLAS_SWAP_LOCK\tclient\t5\t2\t100\t200\t582\t259\t262",
            "SLAS_SWAP_LOCK\tclient\t5\t2\t300\t200\t582\t194\t262",
            "SLAS_SWAP_LOCK\tserver\t5\t2\t100\t200\t582\t194\t262",
        )
        for row in fixtures:
            with self.subTest(row=row), self.assertRaises(ValueError):
                parse_slas(row, "client", 5)

    def test_swap_preserves_group_sizes_and_extracts_only_at_the_responder(self):
        client = parse_slas_swap("SLAS_SWAP\tclient\t5\t2\t3\t0\t100\t194\t259", "client", 5)
        server = parse_slas_swap("SLAS_SWAP\tserver\t5\t3\t2\t1\t200\t259\t194", "server", 5)
        self.assertFalse(client["extracted_witness"])
        self.assertTrue(server["extracted_witness"])
        self.assertEqual(client["sent_bytes"], server["received_bytes"])
        self.assertEqual(client["verified_signatures"], server["adapted_items"])
        self.assertEqual(server["verified_signatures"], client["adapted_items"])
        with self.assertRaises(ValueError):
            parse_slas_swap("SLAS_SWAP\tserver\t5\t3\t2\t0\t200\t259\t194", "server", 5)
        with self.assertRaises(ValueError):
            parse_slas_swap("SLAS_SWAP\tclient\t5\t2\t3\t0\t100\t194\t194", "client", 5)


if __name__ == "__main__":
    unittest.main()
