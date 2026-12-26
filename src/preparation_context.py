"""Canonical host-side Preparation and transaction context fixtures.

The module is a deterministic host-boundary oracle. It does not connect to a
chain, sign a transaction, or submit an RPC request. The transaction helpers
implement canonical serialization for Bitcoin legacy, SegWit v0 BIP-143
and Ethereum EIP-155 signing payloads.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import TypeAlias

from Crypto.Hash import keccak


PREPARATION_DOMAIN = b"OASIS-PREPARATION-TRANSCRIPT-v1"
SEED_DOMAIN = b"OASIS-HOST-SEED-v2"
DEFAULT_PROTOCOL_DOMAIN = b"ParaSwap-OASIS-v1"


def _u32_be(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("u32 out of range")
    return struct.pack(">I", value)


def _u64_be(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("u64 out of range")
    return struct.pack(">Q", value)


def _blob(value: bytes) -> bytes:
    return _u64_be(len(value)) + value


def _text(value: str | bytes) -> bytes:
    encoded = value.encode("utf-8") if isinstance(value, str) else value
    return _blob(encoded)


def _compact_size(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("CompactSize value out of range")
    if value < 0xFD:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def _minimal_be(value: int) -> bytes:
    if value < 0:
        raise ValueError("RLP integers must be non-negative")
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _rlp_bytes(value: bytes) -> bytes:
    if len(value) == 1 and value[0] < 0x80:
        return value
    if len(value) <= 55:
        return bytes([0x80 + len(value)]) + value
    length = _minimal_be(len(value))
    return bytes([0xB7 + len(length)]) + length + value


def _rlp_list(values: list[bytes]) -> bytes:
    payload = b"".join(values)
    if len(payload) <= 55:
        return bytes([0xC0 + len(payload)]) + payload
    length = _minimal_be(len(payload))
    return bytes([0xF7 + len(length)]) + length + payload


def _rlp_uint(value: int) -> bytes:
    if value < 0:
        raise ValueError("RLP integer must be non-negative")
    return _rlp_bytes(b"" if value == 0 else _minimal_be(value))


def _keccak256(value: bytes) -> bytes:
    digest = keccak.new(digest_bits=256)
    digest.update(value)
    return digest.digest()


def canonical_preparation_transcript(preparation_transcript: bytes) -> bytes:
    """Encode only the validated Preparation transcript for ``hprep``."""
    if not isinstance(preparation_transcript, bytes) or not preparation_transcript:
        raise ValueError("a non-empty Preparation transcript is required")
    return PREPARATION_DOMAIN + _blob(preparation_transcript)


def preparation_digest(preparation_transcript: bytes) -> bytes:
    return hashlib.sha256(
        canonical_preparation_transcript(preparation_transcript)
    ).digest()


def host_seed(
    *,
    protocol_domain: str | bytes = DEFAULT_PROTOCOL_DOMAIN,
    swap_id: str,
    ordered_chain_ids: tuple[int, ...],
    key_epoch: int,
    hprep: bytes,
) -> bytes:
    """Derive the OASIS seed from metadata and transcript-only ``hprep``."""
    if not swap_id or not ordered_chain_ids:
        raise ValueError("swap_id and ordered_chain_ids are required")
    if any(chain_id < 0 for chain_id in ordered_chain_ids):
        raise ValueError("chain IDs must be non-negative")
    if key_epoch < 0:
        raise ValueError("key_epoch must be non-negative")
    if len(hprep) != 32:
        raise ValueError("hprep must be exactly 32 bytes")
    encoded = b"".join([
        SEED_DOMAIN,
        _text(protocol_domain),
        _text(swap_id),
        _u32_be(len(ordered_chain_ids)),
        b"".join(_u64_be(chain_id) for chain_id in ordered_chain_ids),
        _u64_be(key_epoch),
        hprep,
    ])
    return hashlib.sha256(encoded).digest()


@dataclass(frozen=True)
class BitcoinInput:
    """One Bitcoin legacy transaction input in host byte notation."""

    prev_txid: bytes
    prev_vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF


BitcoinInputLike: TypeAlias = bytes | BitcoinInput


def _normalize_bitcoin_input(value: BitcoinInputLike) -> BitcoinInput:
    if isinstance(value, BitcoinInput):
        item = value
    elif isinstance(value, bytes) and len(value) == 36:
        # Backward-compatible shorthand: txid followed by wire-order vout.
        item = BitcoinInput(value[:32], int.from_bytes(value[32:], "little"))
    else:
        raise ValueError(
            "Bitcoin inputs must be BitcoinInput or 36-byte txid||vout fixture"
        )
    if len(item.prev_txid) != 32:
        raise ValueError("Bitcoin prev_txid must be 32 bytes")
    if not 0 <= item.prev_vout <= 0xFFFFFFFF:
        raise ValueError("Bitcoin prev_vout out of range")
    if not 0 <= item.sequence <= 0xFFFFFFFF:
        raise ValueError("Bitcoin sequence out of range")
    return item


def _bitcoin_outpoint(item: BitcoinInput) -> bytes:
    return item.prev_txid + struct.pack("<I", item.prev_vout)


def _bitcoin_output(amount: int, script_pubkey: bytes) -> bytes:
    if not 0 <= amount <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("Bitcoin output amount out of range")
    return struct.pack("<Q", amount) + _compact_size(len(script_pubkey)) + script_pubkey


def _sha256d(value: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(value).digest()).digest()


def bitcoin_like_transaction(
    *,
    version: int,
    inputs: tuple[BitcoinInputLike, ...],
    outputs: tuple[tuple[int, bytes], ...],
    locktime: int,
) -> bytes:
    """Serialize a canonical Bitcoin legacy transaction.

    The byte shorthand uses an empty scriptSig and ``0xffffffff`` sequence.
    It is an unsigned fixture, not a signed transaction or RPC submission.
    """
    if not -(1 << 31) <= version < (1 << 31):
        raise ValueError("Bitcoin version out of range")
    if not 0 <= locktime <= 0xFFFFFFFF:
        raise ValueError("Bitcoin locktime out of range")
    normalized = [_normalize_bitcoin_input(item) for item in inputs]
    encoded_inputs = []
    for item in normalized:
        encoded_inputs.append(
            _bitcoin_outpoint(item)
            + _compact_size(len(item.script_sig))
            + item.script_sig
            + struct.pack("<I", item.sequence)
        )
    encoded_outputs = [_bitcoin_output(amount, script) for amount, script in outputs]
    return b"".join([
        struct.pack("<i", version),
        _compact_size(len(encoded_inputs)),
        *encoded_inputs,
        _compact_size(len(encoded_outputs)),
        *encoded_outputs,
        struct.pack("<I", locktime),
    ])


def bitcoin_like_digest(**kwargs: object) -> bytes:
    """Return the Bitcoin legacy txid digest (double SHA-256)."""
    serialized = bitcoin_like_transaction(**kwargs)  # type: ignore[arg-type]
    return _sha256d(serialized)


def bitcoin_legacy_sighash(
    *,
    version: int,
    inputs: tuple[BitcoinInputLike, ...],
    input_index: int,
    script_code: bytes,
    outputs: tuple[tuple[int, bytes], ...],
    locktime: int,
    sighash_type: int = 1,
) -> bytes:
    """Return the legacy Bitcoin ``SIGHASH_ALL`` digest for one input.

    This is the message signed by a legacy input, not the transaction ID.
    Only ``SIGHASH_ALL`` is supported because it is the deterministic fixture
    needed by the host-boundary tests.
    """
    if not 0 <= input_index < len(inputs):
        raise ValueError("Bitcoin input_index out of range")
    if not isinstance(script_code, bytes):
        raise ValueError("Bitcoin script_code must be bytes")
    if sighash_type != 1:
        raise ValueError("only legacy SIGHASH_ALL is supported")
    normalized = [_normalize_bitcoin_input(item) for item in inputs]
    signing_inputs = tuple(
        BitcoinInput(
            prev_txid=item.prev_txid,
            prev_vout=item.prev_vout,
            script_sig=script_code if index == input_index else b"",
            sequence=item.sequence,
        )
        for index, item in enumerate(normalized)
    )
    preimage = bitcoin_like_transaction(
        version=version,
        inputs=signing_inputs,
        outputs=outputs,
        locktime=locktime,
    ) + struct.pack("<I", sighash_type)
    return _sha256d(preimage)


def bitcoin_bip143_sighash(
    *,
    version: int,
    inputs: tuple[BitcoinInputLike, ...],
    input_index: int,
    script_code: bytes,
    input_amount: int,
    outputs: tuple[tuple[int, bytes], ...],
    locktime: int,
    sighash_type: int = 1,
) -> bytes:
    """Hash one SegWit v0 input with BIP-143 SIGHASH_ALL.

    Pass the spent output's value in satoshis and the unprefixed scriptCode
    for this input. Outpoint hashes are in wire byte order.
    """
    if not 0 <= input_index < len(inputs):
        raise ValueError("Bitcoin input_index out of range")
    if not isinstance(script_code, bytes):
        raise ValueError("Bitcoin script_code must be bytes")
    if not 0 <= input_amount <= 21_000_000 * 100_000_000:
        raise ValueError("Bitcoin input amount out of range")
    if sighash_type != 1:
        raise ValueError("only BIP-143 SIGHASH_ALL is supported")
    if not -(1 << 31) <= version < (1 << 31):
        raise ValueError("Bitcoin version out of range")
    if not 0 <= locktime <= 0xFFFFFFFF:
        raise ValueError("Bitcoin locktime out of range")
    normalized = tuple(_normalize_bitcoin_input(item) for item in inputs)
    current = normalized[input_index]
    return _sha256d(b"".join([
        struct.pack("<i", version),
        _sha256d(b"".join(map(_bitcoin_outpoint, normalized))),
        _sha256d(b"".join(struct.pack("<I", item.sequence) for item in normalized)),
        _bitcoin_outpoint(current),
        _compact_size(len(script_code)),
        script_code,
        struct.pack("<QI", input_amount, current.sequence),
        _sha256d(b"".join(_bitcoin_output(amount, script) for amount, script in outputs)),
        struct.pack("<II", locktime, sighash_type),
    ]))


def account_like_transaction(
    *,
    chain_id: int,
    nonce: int,
    sender: bytes,
    recipient: bytes,
    value: int,
    gas_limit: int,
    data: bytes,
    gas_price: int = 1,
) -> bytes:
    """Serialize the canonical Ethereum EIP-155 signing payload.

    ``sender`` is validated as host context but is not part of the signed
    payload. ``recipient=b""`` represents contract creation.
    """
    if chain_id < 0 or nonce < 0 or value < 0 or gas_limit < 0 or gas_price < 0:
        raise ValueError("Ethereum transaction integers must be non-negative")
    if len(sender) != 20 or len(recipient) not in (0, 20):
        raise ValueError("Ethereum sender must be 20 bytes and recipient 0/20 bytes")
    fields = [
        _rlp_uint(nonce),
        _rlp_uint(gas_price),
        _rlp_uint(gas_limit),
        _rlp_bytes(recipient),
        _rlp_uint(value),
        _rlp_bytes(data),
        _rlp_uint(chain_id),
        _rlp_uint(0),
        _rlp_uint(0),
    ]
    return _rlp_list(fields)


def account_like_digest(**kwargs: object) -> bytes:
    """Return the Keccak-256 digest of the EIP-155 signing payload."""
    return _keccak256(account_like_transaction(**kwargs))  # type: ignore[arg-type]


@dataclass(frozen=True)
class PreparationFixture:
    swap_id: str
    ordered_chain_ids: tuple[int, ...]
    key_epoch: int
    preparation_transcript: bytes
    protocol_domain: str = "ParaSwap-OASIS-v1"

    def __post_init__(self) -> None:
        if not self.swap_id or not self.ordered_chain_ids:
            raise ValueError("swap_id and ordered_chain_ids are required")
        if any(chain_id < 0 for chain_id in self.ordered_chain_ids):
            raise ValueError("chain IDs must be non-negative")
        if self.key_epoch < 0:
            raise ValueError("key_epoch must be non-negative")
        canonical_preparation_transcript(self.preparation_transcript)

    @property
    def hprep(self) -> str:
        return preparation_digest(self.preparation_transcript).hex()

    @property
    def seed(self) -> str:
        return host_seed(
            protocol_domain=self.protocol_domain,
            swap_id=self.swap_id,
            ordered_chain_ids=self.ordered_chain_ids,
            key_epoch=self.key_epoch,
            hprep=bytes.fromhex(self.hprep),
        ).hex()
