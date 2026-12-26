import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from preparation_context import (  # noqa: E402
    PreparationFixture,
    BitcoinInput,
    account_like_digest,
    account_like_transaction,
    bitcoin_like_digest,
    bitcoin_like_transaction,
    bitcoin_legacy_sighash,
    bitcoin_bip143_sighash,
)


def bip143_native_p2wpkh():
    """Public BIP-143 native P2WPKH SIGHASH_ALL vector."""
    return {
        "version": 1,
        "inputs": (
            BitcoinInput(bytes.fromhex(
                "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f"
            ), 0, sequence=0xFFFFFFEE),
            BitcoinInput(bytes.fromhex(
                "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a"
            ), 1),
        ),
        "outputs": (
            (112340000, bytes.fromhex("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")),
            (223450000, bytes.fromhex("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac")),
        ),
        "locktime": 17,
        "input_index": 1,
        "input_amount": 600000000,
        "script_code": bytes.fromhex("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac"),
    }


class PreparationContextTests(unittest.TestCase):
    def setUp(self):
        self.fixture = PreparationFixture(
            "swap", (1, 137), 3, b"transcript",
        )

    def test_context_and_seed_are_deterministic_and_bound(self):
        self.assertEqual(len(self.fixture.hprep), 64)
        self.assertEqual(len(self.fixture.seed), 64)
        changed = PreparationFixture("swap", (137, 1), 3, b"transcript")
        self.assertEqual(self.fixture.hprep, changed.hprep)
        self.assertNotEqual(self.fixture.seed, changed.seed)
        changed_transcript = PreparationFixture("swap", (1, 137), 3, b"other")
        self.assertNotEqual(self.fixture.hprep, changed_transcript.hprep)
        self.assertNotEqual(self.fixture.seed, changed_transcript.seed)

    def test_transaction_fixtures_are_domain_separated(self):
        bitcoin = bitcoin_like_transaction(
            version=2,
            inputs=(b"\x11" * 32 + b"\x00\x00\x00\x00",),
            outputs=((1, b"script"),), locktime=0,
        )
        account = account_like_transaction(
            chain_id=1, nonce=0, sender=b"a" * 20, recipient=b"b" * 20, value=1,
            gas_limit=21000, data=b"",
        )
        self.assertNotEqual(bitcoin, account)
        self.assertNotEqual(hashlib.sha256(bitcoin).digest(), hashlib.sha256(account).digest())

    def test_invalid_context_values_are_rejected(self):
        with self.assertRaises(ValueError):
            PreparationFixture("", (1,), 0, b"x").hprep
        with self.assertRaises(ValueError):
            bitcoin_like_transaction(version=2, inputs=(b"bad",), outputs=(), locktime=0)
        with self.assertRaises(ValueError):
            account_like_transaction(
                chain_id=-1, nonce=0, sender=b"a" * 20, recipient=b"b" * 20, value=0,
                gas_limit=1, data=b"",
            )

    def test_eip155_known_answer_vector(self):
        payload = account_like_transaction(
            chain_id=1,
            nonce=9,
            gas_price=20_000_000_000,
            gas_limit=21_000,
            sender=b"\x00" * 20,
            recipient=bytes.fromhex("35" * 20),
            value=1_000_000_000_000_000_000,
            data=b"",
        )
        self.assertEqual(
            payload.hex(),
            "ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080",
        )
        self.assertEqual(
            account_like_digest(
                chain_id=1,
                nonce=9,
                gas_price=20_000_000_000,
                gas_limit=21_000,
                sender=b"\x00" * 20,
                recipient=bytes.fromhex("35" * 20),
                value=1_000_000_000_000_000_000,
                data=b"",
            ).hex(),
            "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53",
        )

    def test_bitcoin_digest_is_double_sha256(self):
        transaction = bitcoin_like_transaction(
            version=2,
            inputs=(b"\x11" * 32 + b"\x00\x00\x00\x00",),
            outputs=((1500, b"\x51"),),
            locktime=42,
        )
        self.assertEqual(
            bitcoin_like_digest(
                version=2,
                inputs=(b"\x11" * 32 + b"\x00\x00\x00\x00",),
                outputs=((1500, b"\x51"),),
                locktime=42,
            ),
            hashlib.sha256(hashlib.sha256(transaction).digest()).digest(),
        )

    def test_preparation_and_bitcoin_known_answers(self):
        fixture = PreparationFixture(
            "swap-2026-01", (1, 137, 42161), 7,
            b"validated-preparation-transcript-v1",
        )
        self.assertEqual(
            fixture.hprep,
            "05172822ac69a8c1742a41d79668933bfb9226215304796eb9816aaf11a11b49",
        )
        self.assertEqual(
            fixture.seed,
            "39e1154ef5e7b66ef1fa895fa1373e82ce248b96043bfe357f5d741e86175aac",
        )
        kwargs = {
            "version": 2,
            "inputs": (b"\x11" * 32 + b"\x00\x00\x00\x00",),
            "outputs": ((1500, b"\x51"),),
            "locktime": 42,
        }
        self.assertEqual(
            hashlib.sha256(bitcoin_like_transaction(**kwargs)).hexdigest(),
            "bf6aa459e448dac35577e39cfcb7e90c2c85289df3988de5d64ac44993df5510",
        )
        self.assertEqual(
            bitcoin_like_digest(**kwargs).hex(),
            "ec666859b1d3a4b9cd1a3ddd755aba47b2134bdb0f9e4c7f29704e91b6a3c311",
        )

    def test_bitcoin_legacy_sighash_is_distinct_and_bound_to_input_script(self):
        kwargs = {
            "version": 2,
            "inputs": (
                b"\x11" * 32 + b"\x00\x00\x00\x00",
                b"\x22" * 32 + b"\x01\x00\x00\x00",
            ),
            "outputs": ((1500, b"\x51"),),
            "locktime": 42,
            "input_index": 0,
            "script_code": b"\x51",
        }
        digest = bitcoin_legacy_sighash(**kwargs)
        self.assertEqual(
            digest.hex(),
            "da79d168f225df9082cf2fe464c0edae22cab00e5496b8e82fecf4ab2118b375",
        )
        self.assertNotEqual(digest, bitcoin_like_digest(
            version=kwargs["version"], inputs=kwargs["inputs"],
            outputs=kwargs["outputs"], locktime=kwargs["locktime"],
        ))
        self.assertNotEqual(
            digest,
            bitcoin_legacy_sighash(**{**kwargs, "script_code": b"\x52"}),
        )

    def test_bip143_native_p2wpkh_known_answer_and_mutations(self):
        args = bip143_native_p2wpkh()
        digest = bitcoin_bip143_sighash(**args)
        self.assertEqual(digest.hex(), "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670")
        for change in (
            {"input_amount": 600000001}, {"input_index": 0},
            {"script_code": b"\x51"}, {"locktime": 18},
            {"outputs": args["outputs"][::-1]},
        ):
            with self.subTest(change=change):
                self.assertNotEqual(digest, bitcoin_bip143_sighash(**(args | change)))
        with self.assertRaisesRegex(ValueError, "SIGHASH_ALL"):
            bitcoin_bip143_sighash(**args, sighash_type=2)


if __name__ == "__main__":
    unittest.main()
