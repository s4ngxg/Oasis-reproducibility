import importlib.util
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


@unittest.skipUnless(importlib.util.find_spec("coincurve") and importlib.util.find_spec("Crypto"),
                     "optional VTKR dependencies")
class SlasVtkrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import slas_vtkr

        cls.v = slas_vtkr
        # Fast arithmetic fixture; not a trusted setup or benchmark parameter.
        n, g, t = ((1 << 255) - 19) * slas_vtkr.Q, 2, 12
        cls.params = slas_vtkr.Parameters(n, g, pow(g, 1 << t, n), t)
        cls.keys = (13, 29)
        cls.public = tuple(slas_vtkr.point(x).format() for x in cls.keys)
        cls.c, cls.p = slas_vtkr.commit(cls.params, cls.keys, 6)

    def test_one_puzzle_releases_ordered_keys(self):
        self.assertTrue(self.v.verify(self.params, self.public, self.c, self.p))
        self.assertEqual(self.v.force_open(self.params, self.c), self.keys)
        self.assertEqual([len(row) for row in self.p.openings], [3, 3])
        recovered = self.v.solve(self.params, self.c.u, self.c.v)
        self.assertEqual(self.v.point(recovered).format(), self.c.decryption_key)

    def test_changing_the_proof_key_order_or_opening_is_rejected(self):
        testing = (
            (self.public, self.c, replace(self.p, z2=self.p.z2 + 1)),
            (self.public, self.c, replace(self.p, z1=self.p.z1 + 1)),
            (self.public[::-1], self.c, self.p),
            (self.public, self.c, replace(self.p, openings=((0, 0, 0), self.p.openings[1]))),
            (self.public, replace(self.c, decryption_key=self.public[0]), self.p),
        )
        for public, commitment, proof in testing:
            with self.subTest(proof_modified=proof != self.p, public=public):
                self.assertFalse(self.v.verify(self.params, public, commitment, proof))
        self.assertFalse(self.v.verify(replace(self.params, steps=13), self.public, self.c, self.p))

    def corrupt(self, count):
        left = tuple(replace(s, tag=bytes([s.tag[0] ^ 1]) + s.tag[1:]) if i < count else s
                     for i, s in enumerate(self.c.rows[0]))
        return replace(self.c, rows=(left, self.c.rows[1]))

    def test_threshold_and_authenticated_share_corruption(self):
        commitment = self.corrupt(2)
        self.assertFalse(self.v.verify(self.params, self.public, commitment, self.p))
        self.assertEqual(self.v.force_open(self.params, commitment), self.keys)
        with self.assertRaisesRegex(ValueError, "too few"):
            self.v.force_open(self.params, self.corrupt(3))

    def test_puzzle_transcript_algebra_and_sequential_solve(self):
        x, r = 127, 257
        u, v = self.v.puzzle(self.params, x, r)
        self.assertEqual(self.v.solve(self.params, u, v), x)
        # Signed z1 and z2 are used by Verify, not by public Solve.
        nu, nv = self.v.puzzle(self.params, -x, -r)
        n = self.params.modulus
        self.assertEqual(u * nu % n, 1)
        self.assertEqual(v * nv % (n * n), 1)
        with self.assertRaisesRegex(ValueError, "group element"):
            self.v.solve(self.params, 0, v)
        with self.assertRaisesRegex(ValueError, "share count"):
            self.v.commit(self.params, self.keys, 5)
