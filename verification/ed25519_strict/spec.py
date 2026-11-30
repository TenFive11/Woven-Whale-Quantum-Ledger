#!/usr/bin/env python3
"""WOVEN-ED25519-STRICT-1, version 1: the executable specification model Verify_spec.

TEST ORACLE ONLY. This module is a reference model for test vectors and differential tests, which
the owner permits (Phase 3 binding decisions, 2026-11-30, item 2, and the contract constraint "pure-
Python curve arithmetic is allowed only as a test oracle and vector generator"). It is NEVER
production code: no production path may import it, its arithmetic is variable-time, it holds no
secret, and it makes no claim of side-channel resistance. Production verification is the Rust
boundary of M3-07, built from reviewed library APIs.

Written from RFC 8032 section 5.1 (pure Ed25519) and the owner's ruling; it imports nothing from the
repository and nothing outside the standard library.

The predicate (owner ruling): accept (A_enc, m, sig) iff
  1. len(A_enc) = 32 and len(sig) = 64; sig = R_enc || S_enc;
  2. A_enc and R_enc are canonical: y < p, decoding succeeds, not (x = 0 and sign bit 1), and the
     re-encoding of the decoded point equals the input;
  3. S = LE(S_enc) satisfies 0 <= S < L (no reduction);
  4. A != O, R != O, [L]A = O and [L]R = O;
  5. k = LE(SHA-512(R_enc || A_enc || m)) mod L;
  6. [S]B = R + [k]A.
Signature validity says nothing about roster membership, authorization or freshness.

Each clause is a separate named function of a `Candidate` returning None (pass) or its reason code.
`CLAUSES` lists them in the normative evaluation order; the first failing clause is the reported
reason. The order changes only the reason, never the verdict. Every clause reads the candidate's
permissive views (lengths fitted, y reduced mod p, the sign of x = 0 ignored, S as a plain integer),
so removing one clause (a planted fault in the tests) leaves the others meaningful. In the
unmodified model those permissive views are never reached past the clause that guards them.
"""
from __future__ import annotations

import hashlib
from functools import cached_property
from typing import Callable, Optional, Tuple

POLICY_ID = "WOVEN-ED25519-STRICT-1"
POLICY_VERSION = 1

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

Point = Tuple[int, int, int, int]        # extended coordinates (X, Y, Z, T): x = X/Z, y = Y/Z, xy = T/Z
IDENTITY: Point = (0, 1, 1, 0)

# ----------------------------------------------------------------------------- reason codes

OK = "OK"
KEY_LENGTH = "KEY_LENGTH"
SIG_LENGTH = "SIG_LENGTH"
A_Y_OUT_OF_RANGE = "A_Y_OUT_OF_RANGE"
A_NOT_ON_CURVE = "A_NOT_ON_CURVE"
A_NEGATIVE_ZERO = "A_NEGATIVE_ZERO"
A_REENCODING_MISMATCH = "A_REENCODING_MISMATCH"
R_Y_OUT_OF_RANGE = "R_Y_OUT_OF_RANGE"
R_NOT_ON_CURVE = "R_NOT_ON_CURVE"
R_NEGATIVE_ZERO = "R_NEGATIVE_ZERO"
R_REENCODING_MISMATCH = "R_REENCODING_MISMATCH"
S_OUT_OF_RANGE = "S_OUT_OF_RANGE"
A_IDENTITY = "A_IDENTITY"
R_IDENTITY = "R_IDENTITY"
A_NOT_PRIME_ORDER = "A_NOT_PRIME_ORDER"
R_NOT_PRIME_ORDER = "R_NOT_PRIME_ORDER"
EQUATION = "EQUATION"
# Text layer (new versioned protocol hex fields, 03_M3 section 3): exactly 2n ASCII hex digits.
HEX_KEY_MALFORMED = "HEX_KEY_MALFORMED"
HEX_SIG_MALFORMED = "HEX_SIG_MALFORMED"

REASONS = (OK, KEY_LENGTH, SIG_LENGTH,
           A_Y_OUT_OF_RANGE, A_NOT_ON_CURVE, A_NEGATIVE_ZERO, A_REENCODING_MISMATCH,
           R_Y_OUT_OF_RANGE, R_NOT_ON_CURVE, R_NEGATIVE_ZERO, R_REENCODING_MISMATCH,
           S_OUT_OF_RANGE, A_IDENTITY, R_IDENTITY, A_NOT_PRIME_ORDER, R_NOT_PRIME_ORDER, EQUATION,
           HEX_KEY_MALFORMED, HEX_SIG_MALFORMED)

# ----------------------------------------------------------------------------- group arithmetic


def point_add(p: Point, q: Point) -> Point:
    """Unified addition on -x^2 + y^2 = 1 + d x^2 y^2 (complete: d is not a square mod p)."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * D * t1 * t2 % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_neg(p: Point) -> Point:
    x, y, z, t = p
    return ((-x) % P, y, z, (-t) % P)


def scalar_mult(n: int, p: Point) -> Point:
    """[n]p for an integer n >= 0 (never reduced: [L + s]B is computed as such)."""
    assert n >= 0
    q = IDENTITY
    while n:
        if n & 1:
            q = point_add(q, p)
        p = point_add(p, p)
        n >>= 1
    return q


def point_equal(p: Point, q: Point) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def is_identity(p: Point) -> bool:
    return point_equal(p, IDENTITY)


def affine(p: Point) -> Tuple[int, int]:
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    return x * zi % P, y * zi % P


def from_affine(x: int, y: int) -> Point:
    return (x % P, y % P, 1, x * y % P)


def encode_point(p: Point) -> bytes:
    """RFC 8032 5.1.2: y little-endian with the low bit of x in bit 255 (always canonical)."""
    x, y = affine(p)
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def raw_encoding(y_field: int, sign: int) -> bytes:
    """32 bytes with an arbitrary 255-bit y field (possibly >= p) and sign bit: for building vectors."""
    assert 0 <= y_field < 2 ** 255 and sign in (0, 1)
    return (y_field | (sign << 255)).to_bytes(32, "little")


def split_encoding(enc: bytes) -> Tuple[int, int]:
    """(y field, sign bit) of a 32-byte encoding."""
    n = int.from_bytes(enc, "little")
    return n & ((1 << 255) - 1), n >> 255


def recover_x(y: int, sign: int) -> Optional[int]:
    """RFC 8032 5.1.3 steps 2 and 3 for a field element y < p: the x of parity `sign` with
    -x^2 + y^2 = 1 + d x^2 y^2, or None when there is none. When x = 0 it returns 0 whatever `sign`
    is: the negative-zero rule is its own clause."""
    assert 0 <= y < P
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P) % P, (P - 5) // 8, P) % P
    vx2 = v * x * x % P
    if vx2 == (-u) % P:
        x = x * SQRT_M1 % P
    elif vx2 != u:
        return None
    if x != 0 and (x & 1) != sign:
        x = P - x
    return x


def decode_permissive(enc: bytes) -> Optional[Point]:
    """A 32-byte encoding with y reduced mod p and the sign of x = 0 ignored, or None when no x
    exists. NOT the policy's decoder (that is `decode_strict`): the permissive view the clauses read."""
    y_field, sign = split_encoding(enc)
    y = y_field % P
    x = recover_x(y, sign)
    return None if x is None else from_affine(x, y)


BASE: Point = from_affine(recover_x(4 * pow(5, P - 2, P) % P, 0), 4 * pow(5, P - 2, P) % P)


def challenge(r_enc: bytes, a_enc: bytes, msg: bytes) -> int:
    """k = LE(SHA-512(R_enc || A_enc || m)) mod L, over the exact input bytes."""
    return int.from_bytes(hashlib.sha512(r_enc + a_enc + msg).digest(), "little") % L


# ----------------------------------------------------------------------------- the candidate


def _fit(data: bytes, n: int) -> bytes:
    """Truncated or zero-padded to n bytes: the permissive view a length-less verifier would use."""
    return data[:n].ljust(n, b"\x00")


class Candidate:
    """One input (key bytes, message bytes, signature bytes) and its lazily computed views."""

    def __init__(self, key: bytes, msg: bytes, sig: bytes) -> None:
        self.key, self.msg, self.sig = bytes(key), bytes(msg), bytes(sig)

    @cached_property
    def a_enc(self) -> bytes:
        return _fit(self.key, 32)

    @cached_property
    def r_enc(self) -> bytes:
        return _fit(self.sig, 64)[:32]

    @cached_property
    def s_int(self) -> int:
        return int.from_bytes(_fit(self.sig, 64)[32:], "little")

    @cached_property
    def A(self) -> Optional[Point]:
        return decode_permissive(self.a_enc)

    @cached_property
    def R(self) -> Optional[Point]:
        return decode_permissive(self.r_enc)

    @cached_property
    def k(self) -> int:
        return challenge(self.r_enc, self.a_enc, self.msg)

    @cached_property
    def sB(self) -> Point:
        return scalar_mult(self.s_int, BASE)

    @cached_property
    def r_plus_kA(self) -> Optional[Point]:
        if self.A is None or self.R is None:
            return None
        return point_add(self.R, scalar_mult(self.k, self.A))

    @cached_property
    def LA(self) -> Optional[Point]:
        return None if self.A is None else scalar_mult(L, self.A)

    @cached_property
    def LR(self) -> Optional[Point]:
        return None if self.R is None else scalar_mult(L, self.R)


# ----------------------------------------------------------------------------- encoding checks


def enc_y_in_range(enc: bytes) -> bool:
    return split_encoding(enc)[0] < P


def enc_on_curve(enc: bytes) -> bool:
    return decode_permissive(enc) is not None


def enc_not_negative_zero(enc: bytes) -> bool:
    """False iff the decoded x is 0 and the sign bit is 1 (x = 0 needs a point; no point is True)."""
    y_field, sign = split_encoding(enc)
    x = recover_x(y_field % P, sign)
    return not (x == 0 and sign == 1)


def enc_reencodes(enc: bytes) -> bool:
    pt = decode_permissive(enc)
    return pt is not None and encode_point(pt) == enc


_ENC_REASONS = {
    "A": (A_Y_OUT_OF_RANGE, A_NOT_ON_CURVE, A_NEGATIVE_ZERO, A_REENCODING_MISMATCH),
    "R": (R_Y_OUT_OF_RANGE, R_NOT_ON_CURVE, R_NEGATIVE_ZERO, R_REENCODING_MISMATCH),
}


def decode_strict(enc: bytes, side: str = "A") -> Tuple[Optional[Point], Optional[str]]:
    """The policy's point decoder for a 32-byte encoding: (point, None) or (None, reason).
    The same four checks, in the same order, as the A or R encoding clauses."""
    assert len(enc) == 32 and side in _ENC_REASONS
    y_range, on_curve, neg_zero, reenc = _ENC_REASONS[side]
    if not enc_y_in_range(enc):
        return None, y_range
    if not enc_on_curve(enc):
        return None, on_curve
    if not enc_not_negative_zero(enc):
        return None, neg_zero
    if not enc_reencodes(enc):
        return None, reenc
    return decode_permissive(enc), None


# ----------------------------------------------------------------------------- the clauses


def clause_key_length(c: Candidate) -> Optional[str]:
    return None if len(c.key) == 32 else KEY_LENGTH


def clause_sig_length(c: Candidate) -> Optional[str]:
    return None if len(c.sig) == 64 else SIG_LENGTH


def clause_a_y_range(c: Candidate) -> Optional[str]:
    return None if enc_y_in_range(c.a_enc) else A_Y_OUT_OF_RANGE


def clause_a_on_curve(c: Candidate) -> Optional[str]:
    return None if c.A is not None else A_NOT_ON_CURVE


def clause_a_negative_zero(c: Candidate) -> Optional[str]:
    return None if enc_not_negative_zero(c.a_enc) else A_NEGATIVE_ZERO


def clause_a_reencoding(c: Candidate) -> Optional[str]:
    return None if enc_reencodes(c.a_enc) else A_REENCODING_MISMATCH


def clause_r_y_range(c: Candidate) -> Optional[str]:
    return None if enc_y_in_range(c.r_enc) else R_Y_OUT_OF_RANGE


def clause_r_on_curve(c: Candidate) -> Optional[str]:
    return None if c.R is not None else R_NOT_ON_CURVE


def clause_r_negative_zero(c: Candidate) -> Optional[str]:
    return None if enc_not_negative_zero(c.r_enc) else R_NEGATIVE_ZERO


def clause_r_reencoding(c: Candidate) -> Optional[str]:
    return None if enc_reencodes(c.r_enc) else R_REENCODING_MISMATCH


def clause_s_range(c: Candidate) -> Optional[str]:
    """0 <= S < L; S is the unsigned little-endian integer of S_enc and is never reduced."""
    return None if 0 <= c.s_int < L else S_OUT_OF_RANGE


def clause_a_not_identity(c: Candidate) -> Optional[str]:
    if c.A is None:
        return A_NOT_ON_CURVE            # fail closed: no point to test
    return A_IDENTITY if is_identity(c.A) else None


def clause_r_not_identity(c: Candidate) -> Optional[str]:
    if c.R is None:
        return R_NOT_ON_CURVE
    return R_IDENTITY if is_identity(c.R) else None


def clause_a_prime_order(c: Candidate) -> Optional[str]:
    """[L]A = O: rejects every nonzero torsion component, not only small-order points."""
    if c.A is None:
        return A_NOT_ON_CURVE
    return None if is_identity(c.LA) else A_NOT_PRIME_ORDER


def clause_r_prime_order(c: Candidate) -> Optional[str]:
    if c.R is None:
        return R_NOT_ON_CURVE
    return None if is_identity(c.LR) else R_NOT_PRIME_ORDER


def clause_equation(c: Candidate) -> Optional[str]:
    """[S]B = R + [k]A, the cofactorless equation, with S as given (never reduced)."""
    if c.A is None:
        return A_NOT_ON_CURVE
    if c.R is None:
        return R_NOT_ON_CURVE
    return None if point_equal(c.sB, c.r_plus_kA) else EQUATION


Clause = Tuple[str, Callable[[Candidate], Optional[str]]]

CLAUSES: Tuple[Clause, ...] = (
    ("key_length", clause_key_length),
    ("sig_length", clause_sig_length),
    ("a_y_range", clause_a_y_range),
    ("a_on_curve", clause_a_on_curve),
    ("a_negative_zero", clause_a_negative_zero),
    ("a_reencoding", clause_a_reencoding),
    ("r_y_range", clause_r_y_range),
    ("r_on_curve", clause_r_on_curve),
    ("r_negative_zero", clause_r_negative_zero),
    ("r_reencoding", clause_r_reencoding),
    ("s_range", clause_s_range),
    ("a_not_identity", clause_a_not_identity),
    ("r_not_identity", clause_r_not_identity),
    ("a_prime_order", clause_a_prime_order),
    ("r_prime_order", clause_r_prime_order),
    ("equation", clause_equation),
)


def evaluate(c: Candidate, clauses: Tuple[Clause, ...] = CLAUSES) -> Tuple[bool, str]:
    """(accept, reason): the first failing clause's reason, or (True, OK)."""
    for _name, fn in clauses:
        reason = fn(c)
        if reason is not None:
            return False, reason
    return True, OK


def violations(c: Candidate) -> Tuple[str, ...]:
    """Every clause the input fails, in clause order (not short-circuited). Analysis only."""
    out = []
    for _name, fn in CLAUSES:
        reason = fn(c)
        if reason is not None and reason not in out:
            out.append(reason)
    return tuple(out)


def verify_spec(key: bytes, msg: bytes, sig: bytes) -> Tuple[bool, str]:
    """Verify_spec: the policy's verdict and reason for exact key, message and signature bytes."""
    return evaluate(Candidate(key, msg, sig))


def verify(key: bytes, msg: bytes, sig: bytes) -> bool:
    return verify_spec(key, msg, sig)[0]


# ----------------------------------------------------------------------------- text layer

HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def parse_hex_field(text: object, nbytes: int) -> Optional[bytes]:
    """03_M3 section 3 for new versioned protocol hex fields: exactly 2 * nbytes ASCII hex
    characters; no whitespace, prefix, sign, Unicode or padding. None when malformed."""
    if not isinstance(text, str) or len(text) != 2 * nbytes:
        return None
    if not all(ch in HEX_DIGITS for ch in text):
        return None
    return bytes.fromhex(text)


def verify_spec_text(key_text: object, msg: bytes, sig_text: object) -> Tuple[bool, str]:
    key = parse_hex_field(key_text, 32)
    if key is None:
        return False, HEX_KEY_MALFORMED
    sig = parse_hex_field(sig_text, 64)
    if sig is None:
        return False, HEX_SIG_MALFORMED
    return verify_spec(key, msg, sig)


# ----------------------------------------------------------------------------- non-normative helpers


def cofactorless_holds(c: Candidate) -> Optional[bool]:
    """NON-NORMATIVE (analysis only): [S]B = R + [k]A on the permissive views; None when a length
    is wrong or a point does not decode."""
    if len(c.key) != 32 or len(c.sig) != 64 or c.r_plus_kA is None:
        return None
    return point_equal(c.sB, c.r_plus_kA)


def cofactored_holds(c: Candidate) -> Optional[bool]:
    """NON-NORMATIVE (analysis only): [8][S]B = [8](R + [k]A) on the permissive views."""
    if len(c.key) != 32 or len(c.sig) != 64 or c.r_plus_kA is None:
        return None
    return point_equal(scalar_mult(8, c.sB), scalar_mult(8, c.r_plus_kA))
