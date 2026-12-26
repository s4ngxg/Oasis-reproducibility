"""Local experimental reconstruction of SLAS VTKR (Wang et al., Figs. 3-6).

Not a deployment implementation or a proof of the concrete instantiation.
The paper leaves scalar ElGamal encoding open. Here the DH KEM wraps a
canonical scalar with AES-SIV. The cross-group proof uses unreduced,
statistically masked integer responses so the RSA and EC equations agree.
"""

from __future__ import annotations

import hashlib
import math
import secrets
import subprocess
from dataclasses import dataclass

from coincurve import PrivateKey, PublicKey
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF


Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MAX_ASSETS = 64
MAX_SHARES = 64
MAX_STEPS = 1_000_000
DOMAIN = b"OASIS-SLAS-VTKR-PROTOTYPE-v1\0"


@dataclass(frozen=True)
class Parameters:
    modulus: int
    generator: int
    delayed: int
    steps: int


@dataclass(frozen=True)
class Share:
    key: bytes
    ephemeral: bytes
    ciphertext: bytes
    tag: bytes


@dataclass(frozen=True)
class Commitment:
    recipients: tuple[bytes, ...]
    decryption_key: bytes
    u: int
    v: int
    rows: tuple[tuple[Share, ...], ...]


@dataclass(frozen=True)
class Proof:
    r1: int
    r2: int
    r3: bytes
    z1: int
    z2: int
    openings: tuple[tuple[int, ...], ...]


def scalar(value: int) -> bytes:
    return value.to_bytes(32, "big")


def point(value: int) -> PublicKey:
    return PrivateKey.from_int(value).public_key


def decode_point(encoded: bytes) -> PublicKey:
    if len(encoded) != 33:
        raise ValueError("expected a compressed curve point")
    key = PublicKey(encoded)
    if key.format() != encoded:
        raise ValueError("noncanonical curve point")
    return key


def unit(value: int, modulus: int) -> bool:
    return 0 < value < modulus and math.gcd(value, modulus) == 1


def validate_params(params: Parameters) -> None:
    n, g, h, steps = params.modulus, params.generator, params.delayed, params.steps
    if (not Q < n or n.bit_length() > 4096 or n % 2 != 1
            or not 1 < g < n - 1 or not 1 < h < n - 1 or not unit(g, n)
            or not unit(h, n) or not 1 <= steps <= MAX_STEPS):
        raise ValueError("invalid time-lock parameters")


def trusted_setup(steps: int, openssl: str) -> Parameters:
    if not 1 <= steps <= MAX_STEPS:
        raise ValueError("invalid sequential squaring count")

    def prime() -> int:
        return int(subprocess.check_output(
            [openssl, "prime", "-generate", "-safe", "-bits", "1024"],
            timeout=120, text=True,
        ))

    for _ in range(8):
        p, q = prime(), prime()
        n = p * q
        if p != q and n.bit_length() == 2048:
            break
    else:
        raise ValueError("could not generate a 2048-bit safe-prime product")
    p1, q1 = (p - 1) // 2, (q - 1) // 2
    for _ in range(1024):
        base = secrets.randbelow(n)
        if not unit(base, n):
            continue
        g = -(base * base) % n
        if pow(g, 2 * p1, n) == 1 or pow(g, 2 * q1, n) == 1:
            continue
        h = pow(g, pow(2, steps, 2 * p1 * q1), n)
        params = Parameters(n, g, h, steps)
        validate_params(params)
        return params
    raise ValueError("could not sample the time-lock generator")


def puzzle(params: Parameters, value: int, randomness: int) -> tuple[int, int]:
    n = params.modulus
    return (pow(params.generator, randomness, n),
            pow(params.delayed, randomness * n, n * n) * (1 + n * value) % (n * n))


def solve(params: Parameters, u: int, v: int) -> int:
    n = params.modulus
    if not unit(u, n) or not unit(v, n * n):
        raise ValueError("invalid puzzle group element")
    for _ in range(params.steps):
        u = u * u % n
    decoded = v * pow(u, -n, n * n) % (n * n)
    value, remainder = divmod(decoded - 1, n)
    if remainder or not 0 <= value < n or value % Q == 0:
        raise ValueError("puzzle did not release a nonzero decryption scalar")
    return value % Q


def lagrange(indices: tuple[int, ...]) -> tuple[int, ...]:
    return tuple(
        math.prod(-j for j in indices if j != i)
        * pow(math.prod(i - j for j in indices if j != i), -1, Q) % Q
        for i in indices
    )


def partition(digest: bytes, shares: int) -> tuple[int, ...]:
    ranked = sorted(range(shares), key=lambda i: hashlib.sha256(DOMAIN + b"subset" + digest + bytes([i])).digest())
    return tuple(sorted(ranked[:shares // 2]))


def encode_statement(params: Parameters, commitment: Commitment) -> bytes:
    width = (params.modulus.bit_length() + 7) // 8
    n = len(commitment.rows[0])
    return b"".join((
        width.to_bytes(2, "big"), params.modulus.to_bytes(width, "big"),
        params.generator.to_bytes(width, "big"), params.delayed.to_bytes(width, "big"),
        params.steps.to_bytes(8, "big"), bytes([len(commitment.rows), n]),
        commitment.decryption_key, commitment.u.to_bytes(width, "big"),
        commitment.v.to_bytes(2 * width, "big"),
        b"".join(commitment.recipients),
        b"".join(s.key + s.ephemeral + s.ciphertext + s.tag for row in commitment.rows for s in row),
    ))


def equality_challenge(params: Parameters, digest: bytes, r1: int, r2: int, r3: bytes) -> int:
    width = (params.modulus.bit_length() + 7) // 8
    wire = r1.to_bytes(width, "big") + r2.to_bytes(2 * width, "big") + r3
    return int.from_bytes(hashlib.sha256(DOMAIN + b"equality" + digest + wire).digest()[:16], "big")


def cipher(shared: bytes, decryption_key: bytes, ephemeral: bytes, share_key: bytes,
           asset: int, index: int):
    aad = DOMAIN + b"scalar-wrap" + decryption_key + ephemeral + share_key + bytes([asset, index])
    aead = AES.new(HKDF(shared, 32, b"", SHA256, context=aad), AES.MODE_SIV)
    aead.update(aad)
    return aead


def unseal(row: Share, shared: bytes, decryption_key: bytes, asset: int, index: int) -> int:
    aead = cipher(shared, decryption_key, row.ephemeral, row.key, asset, index)
    value = int.from_bytes(aead.decrypt_and_verify(row.ciphertext, row.tag), "big")
    if not 0 < value < Q or point(value).format() != row.key:
        raise ValueError("wrong share scalar")
    return value


def commit(params: Parameters, assets: tuple[int, ...], shares: int) -> tuple[Commitment, Proof]:
    validate_params(params)
    if not 1 <= len(assets) <= MAX_ASSETS or any(not 0 < s < Q for s in assets):
        raise ValueError("invalid asset scalar vector")
    if shares % 2 or not 2 <= shares <= MAX_SHARES:
        raise ValueError("share count must be even and bounded")
    d = secrets.randbelow(Q - 1) + 1
    key = point(d)
    d_encoded = key.format()
    rows, randomness = [], []
    for k, secret in enumerate(assets):
        while True:
            coefficients = [secrets.randbelow(Q - 1) + 1 for _ in range(shares // 2)]
            values = [((secret + sum(a * pow(i, j, Q) for j, a in enumerate(coefficients, 1))) % Q)
                      for i in range(1, shares + 1)]
            if all(values):
                break
        row, coins = [], []
        for i, value in enumerate(values):
            r = secrets.randbelow(Q - 1) + 1
            s, ephemeral = point(value).format(), point(r).format()
            aead = cipher(key.multiply(scalar(r)).format(), d_encoded, ephemeral, s, k, i)
            ciphertext, tag = aead.encrypt_and_digest(scalar(value))
            row.append(Share(s, ephemeral, ciphertext, tag))
            coins.append(r)
        rows.append(tuple(row))
        randomness.append(coins)
    n = params.modulus
    while True:
        r = secrets.randbelow(n * n - 1) + 1
        if math.gcd(r, n) == 1:
            break
    u, v = puzzle(params, d, r)
    output = Commitment(tuple(point(s).format() for s in assets), d_encoded, u, v, tuple(rows))
    digest = hashlib.sha256(encode_statement(params, output)).digest()
    opened = partition(digest, shares)
    # Width includes the 128-bit challenge and a separate 128-bit masking margin.
    alpha = secrets.randbelow(n * n << 256)
    beta = secrets.randbelow(Q << 256)
    while beta % Q == 0:
        beta = secrets.randbelow(Q << 256)
    r1, r2 = puzzle(params, beta, alpha)
    r3 = point(beta % Q).format()
    e = equality_challenge(params, digest, r1, r2, r3)
    return output, Proof(r1, r2, r3, alpha - e * r, beta - e * d,
                         tuple(tuple(row[i] for i in opened) for row in randomness))


def verify(params: Parameters, recipients: tuple[bytes, ...], commitment: Commitment, proof: Proof) -> bool:
    try:
        validate_params(params)
        n = params.modulus
        c = commitment
        if (not 1 <= len(c.rows) <= MAX_ASSETS or c.recipients != recipients
                or len(recipients) != len(c.rows) or len(proof.openings) != len(c.rows)
                or abs(proof.z1) >= n * n << 256 or abs(proof.z2) >= Q << 256
                or not unit(c.u, n) or not unit(c.v, n * n)
                or not unit(proof.r1, n) or not unit(proof.r2, n * n)):
            return False
        shares = len(c.rows[0])
        if (not 2 <= shares <= MAX_SHARES or shares % 2
                or any(len(row) != shares for row in c.rows)
                or any(len(o) != shares // 2 for o in proof.openings)
                or any(len(s.key) != 33 or len(s.ephemeral) != 33 or len(s.ciphertext) != 32
                       or len(s.tag) != 16 for row in c.rows for s in row)):
            return False
        target = [decode_point(k) for k in recipients]
        d = decode_point(c.decryption_key)
        r3 = decode_point(proof.r3)
        digest = hashlib.sha256(encode_statement(params, c)).digest()
        e = equality_challenge(params, digest, proof.r1, proof.r2, proof.r3)
        left_u, left_v = puzzle(params, proof.z2, proof.z1)
        if (left_u * pow(c.u, e, n) % n != proof.r1
                or left_v * pow(c.v, e, n * n) % (n * n) != proof.r2):
            return False
        terms = ([point(proof.z2 % Q)] if proof.z2 % Q else []) + ([d.multiply(scalar(e))] if e else [])
        if not terms or PublicKey.combine_keys(terms).format() != r3.format():
            return False
        opened = partition(digest, shares)
        hidden = tuple(i for i in range(shares) if i not in opened)
        weights = {j: lagrange(tuple(i + 1 for i in (*opened, j))) for j in hidden}
        for k, row in enumerate(c.rows):
            keys = [decode_point(s.key) for s in row]
            ephemeral = [decode_point(s.ephemeral) for s in row]
            for i, randomness in zip(opened, proof.openings[k]):
                if not 0 < randomness < Q or point(randomness).format() != ephemeral[i].format():
                    return False
                unseal(row[i], d.multiply(scalar(randomness)).format(), c.decryption_key, k, i)
            for j, factors in weights.items():
                terms = [keys[i].multiply(scalar(a)) for i, a in zip((*opened, j), factors)]
                if PublicKey.combine_keys(terms).format() != target[k].format():
                    return False
        return True
    except (ValueError, OverflowError, TypeError, ZeroDivisionError):
        return False


def force_open(params: Parameters, commitment: Commitment) -> tuple[int, ...]:
    """Open a commitment already accepted by Verify; no trapdoor or proof openings."""
    validate_params(params)
    d = solve(params, commitment.u, commitment.v)
    if point(d).format() != commitment.decryption_key:
        raise ValueError("released scalar does not match the committed decryption key")
    result = []
    for k, row in enumerate(commitment.rows):
        valid = []
        for i, s in enumerate(row):
            try:
                shared = decode_point(s.ephemeral).multiply(scalar(d)).format()
                valid.append((i + 1, unseal(s, shared, commitment.decryption_key, k, i)))
            except ValueError:
                continue
        threshold = len(row) // 2 + 1
        if len(valid) < threshold:
            raise ValueError("too few valid timed shares")
        indices, values = zip(*valid[:threshold])
        secret = sum(v * a for v, a in zip(values, lagrange(indices))) % Q
        if not secret or point(secret).format() != commitment.recipients[k]:
            raise ValueError("interpolated key differs from the committed public key")
        result.append(secret)
    return tuple(result)
