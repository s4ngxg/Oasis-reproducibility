#!/usr/bin/env python3
"""Emit the deterministic host Preparation fixture and known-answer digests."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from preparation_context import (  # noqa: E402
    PreparationFixture,
    account_like_digest,
    account_like_transaction,
    bitcoin_like_digest,
    bitcoin_like_transaction,
    bitcoin_legacy_sighash,
)


def main() -> int:
    fixture = PreparationFixture(
        swap_id="swap-2026-01",
        ordered_chain_ids=(1, 137, 42161),
        key_epoch=7,
        preparation_transcript=b"validated-preparation-transcript-v1",
    )
    bitcoin = bitcoin_like_transaction(
        version=2, inputs=(bytes.fromhex("11" * 32) + b"\x00\x00\x00\x00",),
        outputs=((1500, b"\x51"),), locktime=42,
    )
    account = account_like_transaction(
        chain_id=137, nonce=9, sender=bytes.fromhex("22" * 20),
        recipient=bytes.fromhex("33" * 20), value=1234, gas_limit=21000,
        data=bytes.fromhex("abcdef"),
    )
    mutated = PreparationFixture(
        fixture.swap_id, fixture.ordered_chain_ids, fixture.key_epoch,
        fixture.preparation_transcript + b"!",
    )
    reordered = PreparationFixture(
        fixture.swap_id, tuple(reversed(fixture.ordered_chain_ids)),
        fixture.key_epoch, fixture.preparation_transcript,
    )
    assert len(fixture.hprep) == 64 and len(fixture.seed) == 64
    assert mutated.hprep != fixture.hprep and mutated.seed != fixture.seed
    assert reordered.hprep == fixture.hprep and reordered.seed != fixture.seed
    assert bitcoin != account
    print(json.dumps({
        "schema": "oasis-preparation-fixture-v1",
        "swap_id": fixture.swap_id,
        "ordered_chain_ids": list(fixture.ordered_chain_ids),
        "key_epoch": fixture.key_epoch,
        "hprep": fixture.hprep,
        "seed": fixture.seed,
        "bitcoin_legacy_wire_sha256": hashlib.sha256(bitcoin).hexdigest(),
        "bitcoin_txid": bitcoin_like_digest(
            version=2,
            inputs=(bytes.fromhex("11" * 32) + b"\x00\x00\x00\x00",),
            outputs=((1500, b"\x51"),),
            locktime=42,
        ).hex(),
        "bitcoin_legacy_sighash_all": bitcoin_legacy_sighash(
            version=2,
            inputs=(bytes.fromhex("11" * 32) + b"\x00\x00\x00\x00",),
            input_index=0,
            script_code=b"\x51",
            outputs=((1500, b"\x51"),),
            locktime=42,
        ).hex(),
        "ethereum_eip155_payload_sha256": hashlib.sha256(account).hexdigest(),
        "ethereum_eip155_digest": account_like_digest(
            chain_id=137,
            nonce=9,
            sender=bytes.fromhex("22" * 20),
            recipient=bytes.fromhex("33" * 20),
            value=1234,
            gas_limit=21000,
            data=bytes.fromhex("abcdef"),
        ).hex(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
