#!/usr/bin/env python3
"""The WOVEN-ED25519-STRICT-1 adversarial corpus: a deterministic generator (M3-06).

    python3 -I verification/ed25519_strict/corpus.py --write    regenerate corpus.json
    python3 -I verification/ed25519_strict/corpus.py --check    exit 1 if corpus.json differs

TEST TOOLING ONLY. Every expected verdict and reason is DERIVED from spec.py (the specification
model), never from a backend. Keys, nonces and messages come from SHA-256/SHA-512 of fixed public
labels and counters (no random module, no clock), so the output is the same bytes on every run. The
signer below is RFC 8032 section 5.1.6 in variable-time Python, for building vectors from public test
seeds only; it is not a signer for real keys.

Families (03_M3 section 6, the rows about the primitive):
  rfc8032                      RFC 8032 section 7.1 tests 1-3
  derived200                   the 200 derived keys of test_ed25519_libcrypto.py, signature bytes unchanged
  baseline                     2000 further valid signatures
  bitflip                      one flipped bit in R, S, the key or the message
  wrong_message, wrong_key     a valid signature checked against another message or key
  torsion_A, torsion_R         all eight torsion points (orders 1,2,4,4,8,8,8,8), canonical, as A and as R
  torsion_noncanonical_A/_R    the six non-canonical encodings of torsion points, as A and as R
  noncanonical_y_A/_R          y = p .. p+18 with both sign bits (38 encodings), as A and as R
  negative_zero_A/_R           x = 0 with the sign bit set (y = 1 and y = p-1), as A and as R
  non_decodable_A/_R           y < p with no x on the curve
  mixed_order_A/_R/_both       P + T, P of prime order, T nonzero torsion, canonically encoded
  scalar_out_of_range          S = L, L+1, S+L, S+2L, S+kL (largest below 2^256), 2^256-1, top bits set
  scalar_edge                  S = 0 and S = L-1: the equation decides (no blanket rejection)
  identity_key_identity_R_S0   A = O, R = O, S = 0 (the archive's legacy disagreement)
  length                       key of 0/31/33 bytes, signature of 0/63/65 bytes
  malformed_hex, hex_admitted  the text layer for new versioned hex fields
  cofactored_only              valid under [8][S]B = [8]R + [8][k]A only
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if __package__ in (None, ""):                      # run as a script: python3 -I .../corpus.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from ed25519_strict import spec
else:
    from . import spec

assert __debug__, "run without -O: the generator's construction checks are asserts"

CORPUS_PATH = Path(__file__).resolve().parent / "corpus.json"
LABEL = "woven-m3/ed25519-strict-1/corpus/v1"
B, L, P = spec.BASE, spec.L, spec.P

# ----------------------------------------------------------------------------- derivations


def derive(label: str, i: int = 0) -> bytes:
    return hashlib.sha256(f"{LABEL}/{label}/{i}".encode()).digest()


def derive_scalar(label: str, i: int = 0) -> int:
    """A scalar in [1, L)."""
    return int.from_bytes(hashlib.sha512(f"{LABEL}/scalar/{label}/{i}".encode()).digest(), "little") % (L - 1) + 1


def derive_message(label: str, i: int = 0, n: Optional[int] = None) -> bytes:
    if n is None:
        n = (i * 7) % 97
    out = b""
    j = 0
    while len(out) < n:
        out += hashlib.sha512(f"{LABEL}/msg/{label}/{i}/{j}".encode()).digest()
        j += 1
    return out[:n]


# ----------------------------------------------------------------------------- RFC 8032 signing (test tooling)


def expand_seed(seed: bytes) -> Tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed: bytes) -> bytes:
    return spec.encode_point(spec.scalar_mult(expand_seed(seed)[0], B))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = expand_seed(seed)
    a_enc = spec.encode_point(spec.scalar_mult(a, B))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    r_enc = spec.encode_point(spec.scalar_mult(r, B))
    k = spec.challenge(r_enc, a_enc, msg)
    return r_enc + ((r + k * a) % L).to_bytes(32, "little")


def honest_key(label: str, i: int) -> Tuple[bytes, int, bytes]:
    """(seed, secret scalar a, public key) for a derived test seed."""
    seed = derive("seed/" + label, i)
    a, _ = expand_seed(seed)
    return seed, a, spec.encode_point(spec.scalar_mult(a, B))


def s_bytes(s: int) -> bytes:
    return s.to_bytes(32, "little")


# ----------------------------------------------------------------------------- torsion and encodings


def torsion_points() -> List[spec.Point]:
    """The eight points of order dividing 8, T[i] = [i]T8 for a generator T8 of order 8 (found
    deterministically as [L]Q for the first curve point Q, by y, whose [L]Q has order 8)."""
    y = 2
    while True:
        y += 1
        x = spec.recover_x(y, 0)
        if x is None:
            continue
        t8 = spec.scalar_mult(L, spec.from_affine(x, y))
        if not spec.is_identity(spec.scalar_mult(4, t8)):
            break
    pts = [spec.IDENTITY]
    for _ in range(7):
        pts.append(spec.point_add(pts[-1], t8))
    assert spec.is_identity(spec.point_add(pts[-1], t8))
    return pts


TORSION = torsion_points()


def order_of(t: spec.Point) -> int:
    return next(n for n in (1, 2, 4, 8) if spec.is_identity(spec.scalar_mult(n, t)))


def noncanonical_encodings() -> List[bytes]:
    """All 40 non-canonical 32-byte encodings: y field = p .. p+18 (= 2^255 - 1) with sign 0 and 1,
    then the negative zeros (y = 1 and y = p-1 with the sign bit set)."""
    out = [spec.raw_encoding(y, s) for y in range(P, 2 ** 255) for s in (0, 1)]
    out += [spec.raw_encoding(1, 1), spec.raw_encoding(P - 1, 1)]
    return out


def torsion_noncanonical() -> List[Tuple[int, bytes]]:
    """(torsion index, encoding) for the six non-canonical encodings of torsion points."""
    out = []
    for i, t in enumerate(TORSION):
        x, y = spec.affine(t)
        if x == 0:
            out.append((i, spec.raw_encoding(y, 1)))
        if y + P < 2 ** 255:
            out.append((i, spec.raw_encoding(y + P, x & 1)))
            if x == 0:
                out.append((i, spec.raw_encoding(y + P, 1)))
    assert len(out) == 6
    return out


def non_decodable_ys(n: int) -> List[int]:
    out, y = [], 1
    while len(out) < n:
        y += 1
        if spec.recover_x(y, 0) is None:
            out.append(y)
    return out


# ----------------------------------------------------------------------------- the builder


class Builder:
    def __init__(self) -> None:
        self.vectors: List[Dict] = []
        self._ids: set = set()

    def _id(self, family: str, vid: str) -> str:
        full = f"{family}/{vid}"
        assert full not in self._ids, full
        self._ids.add(full)
        return full

    def add(self, family: str, vid: str, key: bytes, msg: bytes, sig: bytes, note: str = "",
            seed: Optional[bytes] = None) -> spec.Candidate:
        c = spec.Candidate(key, msg, sig)
        accept, reason = spec.evaluate(c)
        v = {"id": self._id(family, vid), "family": family, "layer": "bytes",
             "key_hex": key.hex(), "msg_hex": msg.hex(), "sig_hex": sig.hex(),
             "expect": {"accept": accept, "reason": reason},
             "violations": list(spec.violations(c)),
             "cofactorless": spec.cofactorless_holds(c), "cofactored": spec.cofactored_holds(c),
             "note": note}
        if seed is not None:
            v["seed_hex"] = seed.hex()
        self.vectors.append(v)
        return c

    def add_text(self, family: str, vid: str, key_text: str, msg: bytes, sig_text: str, note: str = "") -> None:
        accept, reason = spec.verify_spec_text(key_text, msg, sig_text)
        key, sig = spec.parse_hex_field(key_text, 32), spec.parse_hex_field(sig_text, 64)
        if key is None or sig is None:
            viol, cl, cf = [reason], None, None
        else:
            c = spec.Candidate(key, msg, sig)
            viol, cl, cf = list(spec.violations(c)), spec.cofactorless_holds(c), spec.cofactored_holds(c)
        self.vectors.append({"id": self._id(family, vid), "family": family, "layer": "text",
                             "key_text": key_text, "msg_hex": msg.hex(), "sig_text": sig_text,
                             "expect": {"accept": accept, "reason": reason}, "violations": viol,
                             "cofactorless": cl, "cofactored": cf, "note": note})


def holds(c: spec.Candidate) -> Tuple[Optional[bool], Optional[bool]]:
    return spec.cofactorless_holds(c), spec.cofactored_holds(c)


# ----------------------------------------------------------------------------- families

RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def gen_valid(b: Builder) -> None:
    for i, (seed_hex, pk_hex, msg_hex, sig_hex) in enumerate(RFC8032, start=1):
        seed, pk, msg, sig = (bytes.fromhex(x) for x in (seed_hex, pk_hex, msg_hex, sig_hex))
        assert public_key(seed) == pk and sign(seed, msg) == sig
        b.add("rfc8032", f"test{i}", pk, msg, sig, "RFC 8032 section 7.1, TEST %d" % i, seed=seed)
    for i in range(200):   # verification/test_ed25519_libcrypto.py test_agrees_with_the_pure_python_code
        seed = hashlib.sha256(b"seed%d" % i).digest()
        msg = hashlib.sha512(b"msg%d" % i).digest() * (i % 3) + bytes([i % 256]) * (i % 7)
        b.add("derived200", f"{i:03d}", public_key(seed), msg, sign(seed, msg),
              "seed = SHA-256('seed%d'), as test_ed25519_libcrypto.py" % i, seed=seed)
    for i in range(2000):
        seed, _a, pk = honest_key("baseline", i)
        msg = derive_message("baseline", i)
        c = b.add("baseline", f"{i:04d}", pk, msg, sign(seed, msg))
        assert holds(c) == (True, True)


def gen_tampered(b: Builder) -> None:
    for i in range(512):
        seed, _a, pk = honest_key("bitflip", i)
        msg = derive_message("bitflip", i, n=1 + (i * 5) % 64)
        sig = sign(seed, msg)
        sel = int.from_bytes(derive("bitflip/bit", i), "little")
        target = ("R", "S", "key", "msg")[i % 4]
        key2, msg2, sig2 = pk, msg, sig
        if target == "R":
            bit = sel % 256
            sig2 = bytearray(sig); sig2[bit // 8] ^= 1 << (bit % 8); sig2 = bytes(sig2)
        elif target == "S":
            bit = 256 + sel % 256
            sig2 = bytearray(sig); sig2[bit // 8] ^= 1 << (bit % 8); sig2 = bytes(sig2)
        elif target == "key":
            bit = sel % 256
            key2 = bytearray(pk); key2[bit // 8] ^= 1 << (bit % 8); key2 = bytes(key2)
        else:
            bit = sel % (8 * len(msg))
            msg2 = bytearray(msg); msg2[bit // 8] ^= 1 << (bit % 8); msg2 = bytes(msg2)
        b.add("bitflip", f"{i:03d}", key2, msg2, sig2, f"bit {bit} of the {target}")
    for i in range(32):
        seed, _a, pk = honest_key("wrong_message", i)
        msg = derive_message("wrong_message", i, n=8 + i)
        other = derive_message("wrong_message/other", i, n=8 + i)
        assert other != msg
        b.add("wrong_message", f"{i:02d}", pk, other, sign(seed, msg), "signature of another message")
    for i in range(32):
        seed, _a, _pk = honest_key("wrong_key", i)
        _seed2, _a2, pk2 = honest_key("wrong_key/other", i)
        msg = derive_message("wrong_key", i, n=8 + i)
        b.add("wrong_key", f"{i:02d}", pk2, msg, sign(seed, msg), "signature by another key")


def search_message(label: str, a_enc: bytes, r_enc: bytes, want) -> Tuple[bytes, int]:
    """The first derived message m (and its k) with want(k) true."""
    j = 0
    while True:
        msg = derive_message(label, j, n=16)
        k = spec.challenge(r_enc, a_enc, msg)
        if want(k):
            return msg, k
        j += 1


def small_order_a(b: Builder, family: str, vid: str, a_enc: bytes, t: spec.Point, label: str, eq: bool,
                  note: str) -> spec.Candidate:
    """A = a torsion point t (any encoding of it), R = [r]B, S = r: the cofactorless equation holds
    iff [k]t = O. eq=True searches a message for that, eq=False for the opposite."""
    o = order_of(t)
    r = derive_scalar(label)
    r_enc = spec.encode_point(spec.scalar_mult(r, B))
    msg, k = search_message(label, a_enc, r_enc, (lambda k: k % o == 0) if eq else (lambda k: k % o != 0))
    c = b.add(family, vid, a_enc, msg, r_enc + s_bytes(r), f"{note}; A of order {o}; R = [r]B, S = r; k mod {o} = {k % o}")
    assert holds(c) == ((True, True) if eq else (False, True)), (family, vid)
    return c


def small_order_r(b: Builder, family: str, vid: str, r_enc: bytes, t: spec.Point, label: str,
                  note: str) -> spec.Candidate:
    """R = a torsion point t (any encoding), A honest, S = k*a: [S]B = [k]A, so the cofactorless
    equation holds iff t = O, the cofactored one always."""
    _seed, a, pk = honest_key(label, 0)
    msg = derive_message(label, 0, n=16)
    k = spec.challenge(r_enc, pk, msg)
    c = b.add(family, vid, pk, msg, r_enc + s_bytes(k * a % L), f"{note}; R of order {order_of(t)}; S = k*a mod L")
    assert holds(c) == ((True, True) if spec.is_identity(t) else (False, True)), (family, vid)
    return c


def gen_torsion(b: Builder) -> None:
    for i, t in enumerate(TORSION):
        enc = spec.encode_point(t)
        small_order_a(b, "torsion_A", f"T{i}", enc, t, f"torsion_A/{i}", True, f"T{i} canonical")
        small_order_r(b, "torsion_R", f"T{i}", enc, t, f"torsion_R/{i}", f"T{i} canonical")
    for n, (i, enc) in enumerate(torsion_noncanonical()):
        t = TORSION[i]
        assert spec.point_equal(spec.decode_permissive(enc), t) and spec.encode_point(t) != enc
        small_order_a(b, "torsion_noncanonical_A", f"{n}/T{i}", enc, t, f"torsion_nc_A/{n}", True, f"T{i} non-canonical")
        small_order_r(b, "torsion_noncanonical_R", f"{n}/T{i}", enc, t, f"torsion_nc_R/{n}", f"T{i} non-canonical")


def gen_encodings(b: Builder) -> None:
    for n, enc in enumerate(noncanonical_encodings()):
        y_field, sign_bit = spec.split_encoding(enc)
        tag = f"y=p+{y_field - P}" if y_field >= P else ("y=1" if y_field == 1 else "y=p-1")
        family_a = "noncanonical_y_A" if y_field >= P else "negative_zero_A"
        family_r = "noncanonical_y_R" if y_field >= P else "negative_zero_R"
        note = f"{tag}, sign {sign_bit}"
        pt = spec.decode_permissive(enc)
        if pt is not None and spec.is_identity(spec.scalar_mult(8, pt)):
            small_order_a(b, family_a, f"{n:02d}", enc, pt, f"enc_A/{n}", True, note)
            small_order_r(b, family_r, f"{n:02d}", enc, pt, f"enc_R/{n}", note)
            continue
        # not decodable, or a mixed-order point of unknown discrete logarithm: a generic signature
        r = derive_scalar(f"enc_A/{n}")
        r_enc = spec.encode_point(spec.scalar_mult(r, B))
        msg = derive_message(f"enc_A/{n}", 0, n=16)
        kind = "not on the curve" if pt is None else "mixed order, unknown dlog"
        b.add(family_a, f"{n:02d}", enc, msg, r_enc + s_bytes(r), f"{note}; {kind}; R = [r]B, S = r")
        _seed, a, pk = honest_key(f"enc_R/{n}", 0)
        msg = derive_message(f"enc_R/{n}", 0, n=16)
        b.add(family_r, f"{n:02d}", pk, msg, enc + s_bytes(spec.challenge(enc, pk, msg) * a % L),
              f"{note}; {kind}; S = k*a mod L")
    for n, y in enumerate(non_decodable_ys(4)):
        enc = spec.raw_encoding(y, 0)
        r = derive_scalar(f"nd_A/{n}")
        r_enc = spec.encode_point(spec.scalar_mult(r, B))
        b.add("non_decodable_A", f"y{y}", enc, derive_message(f"nd_A/{n}", 0, n=16), r_enc + s_bytes(r),
              f"y = {y}: (y^2-1)/(d y^2+1) is not a square")
        _seed, a, pk = honest_key(f"nd_R/{n}", 0)
        msg = derive_message(f"nd_R/{n}", 0, n=16)
        b.add("non_decodable_R", f"y{y}", pk, msg, enc + s_bytes(derive_scalar(f"nd_R/{n}")),
              f"y = {y}: (y^2-1)/(d y^2+1) is not a square")


def mixed_point(label: str, t: spec.Point) -> Tuple[int, spec.Point, bytes]:
    a = derive_scalar(label)
    pt = spec.point_add(spec.scalar_mult(a, B), t)
    return a, pt, spec.encode_point(pt)


def gen_mixed(b: Builder) -> None:
    for i in range(1, 8):
        t = TORSION[i]
        o = order_of(t)
        a, _pt, a_enc = mixed_point(f"mixed_A/{i}", t)
        r = derive_scalar(f"mixed_A/{i}/r")
        r_enc = spec.encode_point(spec.scalar_mult(r, B))
        msg, k = search_message(f"mixed_A/{i}", a_enc, r_enc, lambda k: k % o == 0)
        c = b.add("mixed_order_A", f"T{i}", a_enc, msg, r_enc + s_bytes((r + k * a) % L),
                  f"A = [a]B + T{i} (T of order {o}), R = [r]B, S = r + k*a; k mod {o} = 0")
        assert holds(c) == (True, True)

        _seed, a2, pk = honest_key(f"mixed_R/{i}", 0)
        r2, _rpt, r2_enc = mixed_point(f"mixed_R/{i}", t)
        msg = derive_message(f"mixed_R/{i}", 0, n=16)
        k = spec.challenge(r2_enc, pk, msg)
        c = b.add("mixed_order_R", f"T{i}", pk, msg, r2_enc + s_bytes((r2 + k * a2) % L),
                  f"R = [r]B + T{i} (T of order {o}), S = r + k*a")
        assert holds(c) == (False, True)

        a3, _pt3, a3_enc = mixed_point(f"mixed_both/{i}/A", t)
        r3 = derive_scalar(f"mixed_both/{i}/r")
        j, found = 0, None
        while found is None:
            msg = derive_message(f"mixed_both/{i}", j, n=16)
            j += 1
            for t2i in range(1, 8):
                r3_pt = spec.point_add(spec.scalar_mult(r3, B), TORSION[t2i])
                r3_enc = spec.encode_point(r3_pt)
                k = spec.challenge(r3_enc, a3_enc, msg)
                if spec.is_identity(spec.point_add(TORSION[t2i], spec.scalar_mult(k, t))):
                    found = (msg, t2i, r3_enc, k)
                    break
        msg, t2i, r3_enc, k = found
        c = b.add("mixed_order_both", f"T{i}", a3_enc, msg, r3_enc + s_bytes((r3 + k * a3) % L),
                  f"A = [a]B + T{i}, R = [r]B + T{t2i}, T{t2i} + [k]T{i} = O, S = r + k*a")
        assert holds(c) == (True, True)


def gen_scalars(b: Builder) -> None:
    for i in range(4):
        seed, _a, pk = honest_key("scalar", i)
        msg = derive_message("scalar", i, n=24)
        sig = sign(seed, msg)
        r_enc, s = sig[:32], int.from_bytes(sig[32:], "little")
        kmax = (2 ** 256 - 1 - s) // L
        for tag, value, why in (
            ("S+L", s + L, "congruent to the valid S"),
            ("S+2L", s + 2 * L, "congruent to the valid S"),
            ("S+kL", s + kmax * L, f"k = {kmax}, the largest with S+kL < 2^256; congruent to the valid S"),
            ("S=L", L, "the group order itself"),
            ("S=L+1", L + 1, "one above the group order"),
            ("S=2^256-1", 2 ** 256 - 1, "the maximal 256-bit scalar"),
            ("S|2^255", s | (1 << 255), "the top bit set"),
            ("S|2^253", s | (1 << 253), "bit 253 set (above L)"),
        ):
            c = b.add("scalar_out_of_range", f"{i}/{tag}", pk, msg, r_enc + s_bytes(value), f"{tag}: {why}")
            if why.startswith("congruent") or tag.startswith("S+"):
                assert spec.cofactorless_holds(c), tag
        for tag, value in (("S=0", 0), ("S=L-1", L - 1)):
            r = derive_scalar(f"scalar_edge/{tag}", i)
            r_enc2 = spec.encode_point(spec.scalar_mult(r, B))
            b.add("scalar_edge", f"{i}/{tag}", pk, msg, r_enc2 + s_bytes(value),
                  f"{tag}: admitted A and R, the equation decides (here it fails). Building a valid "
                  f"signature with this S for an admitted A and R would need R = [S]B - [k]A with k "
                  f"hashing R, a fixed point of SHA-512; infeasible under the hash assumption (Assumed, "
                  f"not shown)")


def gen_identity(b: Builder) -> None:
    ident = spec.encode_point(spec.IDENTITY)
    assert ident == bytes([1]) + bytes(31)
    for i in range(8):
        msg = derive_message("identity", i, n=i * 5)
        c = b.add("identity_key_identity_R_S0", f"{i}", ident, msg, ident + s_bytes(0),
                  "A = O, R = O, S = 0: [0]B = O + [k]O for every message")
        assert holds(c) == (True, True)


def gen_lengths(b: Builder) -> None:
    def key_ending_in_zero(n):
        found, i = [], 0
        while len(found) < n:
            seed, _a, pk = honest_key("len/key31", i)
            i += 1
            if pk[31] == 0:
                found.append((seed, pk))
        return found

    for i, (seed, pk) in enumerate(key_ending_in_zero(4)):
        msg = derive_message("len/key31", i, n=12)
        b.add("length", f"key31/{i}", pk[:31], msg, sign(seed, msg),
              "the valid key without its last byte (0x00): zero-padding would restore it")
    for i in range(4):
        seed, _a, pk = honest_key("len", i)
        msg = derive_message("len", i, n=12)
        sig = sign(seed, msg)
        b.add("length", f"key33/{i}", pk + bytes([i * 0x55 % 256]), msg, sig, "the valid key and one more byte")
        b.add("length", f"key0/{i}", b"", msg, sig, "an empty key")
        b.add("length", f"sig65/{i}", pk, msg, sig + bytes([i * 0x55 % 256]), "the valid signature and one more byte")
        b.add("length", f"sig0/{i}", pk, msg, b"", "an empty signature")
    i, n = 0, 0
    while n < 4:
        seed, _a, pk = honest_key("len/sig63", n)
        msg = derive_message("len/sig63", i, n=12)
        i += 1
        sig = sign(seed, msg)
        if sig[63] == 0:
            b.add("length", f"sig63/{n}", pk, msg, sig[:63],
                  "the valid signature without its last byte (0x00): zero-padding would restore it")
            n += 1


def gen_hex(b: Builder) -> None:
    seed, _a, pk = honest_key("hex", 0)
    msg = derive_message("hex", 0, n=20)
    sig = sign(seed, msg)
    kh, sh = pk.hex(), sig.hex()
    assert any(ch in "abcdef" for ch in kh) and any(ch in "abcdef" for ch in sh)
    b.add_text("hex_admitted", "lower", kh, msg, sh, "canonical lowercase hex")
    b.add_text("hex_admitted", "upper", kh.upper(), msg, sh.upper(), "uppercase ASCII hex digits")
    b.add_text("hex_admitted", "mixed", kh[:32].upper() + kh[32:], msg, sh[:64] + sh[64:].upper(), "mixed case")
    bad_key = [
        ("odd", kh[:-1], "63 characters"),
        ("short", kh[:-2], "62 characters (31 bytes)"),
        ("long", kh + "00", "66 characters (33 bytes)"),
        ("empty", "", "empty"),
        ("prefix_0x", "0x" + kh, "0x prefix"),
        ("nonhex_g", "g" + kh[1:], "a non-hex letter"),
        ("inner_space", kh[:32] + " " + kh[32:], "a space between two bytes"),
        ("leading_space", " " + kh, "a leading space"),
        ("trailing_newline", kh + "\n", "a trailing newline"),
        ("fullwidth_digit", "０" + kh[1:], "a FULLWIDTH DIGIT ZERO"),
        ("nul", kh[:-1] + "\x00", "a NUL character"),
    ]
    for tag, text, why in bad_key:
        b.add_text("malformed_hex", f"key/{tag}", text, msg, sh, f"key text: {why}")
    bad_sig = [
        ("odd", sh[:-1], "127 characters"),
        ("short", sh[:-2], "126 characters (63 bytes)"),
        ("long", sh + "00", "130 characters (65 bytes)"),
        ("prefix_0x", "0x" + sh, "0x prefix"),
        ("nonhex_z", sh[:-1] + "z", "a non-hex letter"),
        ("inner_space", sh[:64] + " " + sh[64:], "a space between R and S"),
        ("trailing_space", sh + " ", "a trailing space"),
        ("tab", sh[:2] + "\t" + sh[2:], "a tab between two bytes"),
        ("plus", "+" + sh[1:], "a sign character"),
    ]
    for tag, text, why in bad_sig:
        b.add_text("malformed_hex", f"sig/{tag}", kh, msg, text, f"signature text: {why}")


def gen_cofactored_only(b: Builder) -> None:
    for i in range(1, 8):
        t = TORSION[i]
        small_order_a(b, "cofactored_only", f"A_T{i}", spec.encode_point(t), t, f"cof_A/{i}", False,
                      f"A = T{i} canonical")
        c = small_order_r(b, "cofactored_only", f"R_T{i}", spec.encode_point(t), t, f"cof_R/{i}", f"R = T{i} canonical")
        assert holds(c) == (False, True)
    for i in (1, 2, 4):
        t = TORSION[i]
        o = order_of(t)
        a, _pt, a_enc = mixed_point(f"cof_mixedA/{i}", t)
        r = derive_scalar(f"cof_mixedA/{i}/r")
        r_enc = spec.encode_point(spec.scalar_mult(r, B))
        msg, k = search_message(f"cof_mixedA/{i}", a_enc, r_enc, lambda k: k % o != 0)
        c = b.add("cofactored_only", f"mixedA_T{i}", a_enc, msg, r_enc + s_bytes((r + k * a) % L),
                  f"A = [a]B + T{i}, R = [r]B, S = r + k*a; k mod {o} = {k % o}")
        assert holds(c) == (False, True)


def build() -> List[Dict]:
    b = Builder()
    gen_valid(b)
    gen_tampered(b)
    gen_torsion(b)
    gen_encodings(b)
    gen_mixed(b)
    gen_scalars(b)
    gen_identity(b)
    gen_lengths(b)
    gen_hex(b)
    gen_cofactored_only(b)
    return b.vectors


def render(vectors: List[Dict]) -> str:
    families: Dict[str, int] = {}
    for v in vectors:
        families[v["family"]] = families.get(v["family"], 0) + 1
    head = {
        "policy": spec.POLICY_ID,
        "policy_version": spec.POLICY_VERSION,
        "generator": "verification/ed25519_strict/corpus.py",
        "derivation": "expected verdicts and reasons come from verification/ed25519_strict/spec.py "
                      "(a test oracle only), never from a backend",
        "families": families,
    }
    lines = [json.dumps(head, sort_keys=True, ensure_ascii=True)[:-1] + ', "vectors": [']
    lines.append(",\n".join(json.dumps(v, sort_keys=True, ensure_ascii=True) for v in vectors))
    lines.append("]}")
    return "\n".join(lines) + "\n"


def main(argv: List[str]) -> int:
    if argv not in (["--write"], ["--check"]):
        print(__doc__.split("\n\n")[1])
        return 2
    text = render(build())
    if argv == ["--write"]:
        CORPUS_PATH.write_bytes(text.encode("utf-8"))
        print(f"wrote {CORPUS_PATH} ({len(text)} bytes, sha256 {hashlib.sha256(text.encode()).hexdigest()})")
        return 0
    same = CORPUS_PATH.exists() and CORPUS_PATH.read_bytes() == text.encode("utf-8")
    print("corpus.json matches the generator" if same else "corpus.json DIFFERS from the generator")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
