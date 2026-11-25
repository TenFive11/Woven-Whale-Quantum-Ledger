#!/usr/bin/env python3
"""Ed25519: the pure-Python implementations in this repository against RFC 8032 and, when it is
installed, against the `cryptography` package.

Run:   python3 -I verification/test_ed25519_vectors.py          (stdlib only; about 5 s)

Three suites carry their own copy of a pure-Python RFC 8032 Ed25519 (the gate suite signs
with HMAC and has none):
  run_p3_p4_repaired_suite.py   supplied, verbatim
  run_p3_p4_rev3_suite.py
  run_p5_multiheight_testnet.py

Checked for each copy:
  - RFC 8032 section 7.1, tests 1 to 3: public key and signature are reproduced exactly, and
    the signature verifies;
  - a flipped bit in the message, the signature or the public key is rejected, as is a
    signature of the wrong length;
  - a signature whose scalar S is not reduced (S + L) is rejected, as RFC 8032 section 5.1.7
    requires, so a signature cannot be re-encoded into a second valid one;
  - if `cryptography` can be imported: on 40 derived keys and messages the copy and the
    package produce the same public key and the same signature, and each accepts the other's.
    Without the package those checks are skipped and the run says so.

What this does not show: that the pure-Python code is constant-time. It is not (variable-time
scalar multiplication), which is recorded as an open risk; these suites are research vectors,
not production signers. The vectors themselves were confirmed against `cryptography` 50.0.1
when this file was written (2026-11-24).
"""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path
from typing import Any, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_p3_p4_repaired_suite as repaired  # noqa: E402
import run_p3_p4_rev3_suite as rev3  # noqa: E402
import run_p5_multiheight_testnet as p5  # noqa: E402

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    HAVE_CRYPTOGRAPHY = True
except ImportError:                                   # the suites themselves never need it
    HAVE_CRYPTOGRAPHY = False

IMPLEMENTATIONS: List[Tuple[str, Any]] = [("repaired", repaired), ("rev3", rev3), ("p5", p5)]
L = 2 ** 252 + 27742317777372353535851937790883648493        # order of the base point

# RFC 8032, section 7.1: (secret key, public key, message, signature), hex.
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
     "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


def flip(data: bytes, bit: int) -> bytes:
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def derived(i: int) -> Tuple[bytes, bytes]:
    """A seed and a message derived from a counter: repeatable, no random module."""
    seed = hashlib.sha256(f"woven-ed25519-seed-{i}".encode()).digest()
    msg = hashlib.sha512(f"woven-ed25519-msg-{i}".encode()).digest()[: (i * 7) % 65]
    return seed, msg


class Rfc8032Vectors(unittest.TestCase):
    def test_public_key_signature_and_verification(self) -> None:
        for name, impl in IMPLEMENTATIONS:
            for n, (sk, pk, msg, sig) in enumerate(RFC8032, 1):
                seed, message = bytes.fromhex(sk), bytes.fromhex(msg)
                self.assertEqual(impl.ed25519_public_key(seed).hex(), pk, f"{name}: public key, test {n}")
                self.assertEqual(impl.ed25519_sign(seed, message).hex(), sig, f"{name}: signature, test {n}")
                self.assertTrue(impl.ed25519_verify(bytes.fromhex(pk), message, bytes.fromhex(sig)), f"{name}: verify, test {n}")

    def test_any_changed_bit_is_rejected(self) -> None:
        for name, impl in IMPLEMENTATIONS:
            for n, (_sk, pk, msg, sig) in enumerate(RFC8032, 1):
                public, message, signature = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
                for bit in (0, 7, 100, 255, 256, 300, 511):
                    self.assertFalse(impl.ed25519_verify(public, message, flip(signature, bit)), f"{name}: signature bit {bit}, test {n}")
                for bit in (0, 100, 255):
                    self.assertFalse(impl.ed25519_verify(flip(public, bit), message, signature), f"{name}: key bit {bit}, test {n}")
                if message:
                    self.assertFalse(impl.ed25519_verify(public, flip(message, 0), signature), f"{name}: message, test {n}")
                self.assertFalse(impl.ed25519_verify(public, message + b"\x00", signature), f"{name}: longer message, test {n}")

    def test_malformed_signatures_and_keys_are_rejected(self) -> None:
        for name, impl in IMPLEMENTATIONS:
            _sk, pk, msg, sig = RFC8032[2]
            public, message, signature = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
            for bad in (b"", signature[:63], signature + b"\x00", bytes(64)):
                self.assertFalse(impl.ed25519_verify(public, message, bad), f"{name}: signature of {len(bad)} bytes")
            for bad_key in (b"", public[:31], public + b"\x00"):
                self.assertFalse(impl.ed25519_verify(bad_key, message, signature), f"{name}: key of {len(bad_key)} bytes")

    def test_unreduced_scalar_is_rejected(self) -> None:
        # (R, S) and (R, S + L) satisfy the same curve equation. RFC 8032 section 5.1.7 requires
        # S < L, so only one of them is a signature.
        for name, impl in IMPLEMENTATIONS:
            for n, (_sk, pk, msg, sig) in enumerate(RFC8032, 1):
                signature = bytes.fromhex(sig)
                s_plus_l = int.from_bytes(signature[32:], "little") + L
                self.assertLess(s_plus_l, 2 ** 256)
                forged = signature[:32] + s_plus_l.to_bytes(32, "little")
                self.assertFalse(impl.ed25519_verify(bytes.fromhex(pk), bytes.fromhex(msg), forged),
                                 f"{name}: accepted S + L as a second signature, test {n}")


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "the cryptography package is not installed: cross-implementation checks skipped")
class AgainstCryptography(unittest.TestCase):
    def test_same_keys_and_signatures_and_mutual_acceptance(self) -> None:
        for name, impl in IMPLEMENTATIONS:
            for i in range(40):
                seed, msg = derived(i)
                key = Ed25519PrivateKey.from_private_bytes(seed)
                public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                signature = key.sign(msg)
                self.assertEqual(impl.ed25519_public_key(seed), public, f"{name}: public key {i}")
                self.assertEqual(impl.ed25519_sign(seed, msg), signature, f"{name}: signature {i}")
                self.assertTrue(impl.ed25519_verify(public, msg, signature), f"{name}: rejects the package's signature {i}")
                Ed25519PublicKey.from_public_bytes(impl.ed25519_public_key(seed)).verify(impl.ed25519_sign(seed, msg), msg)

    def test_both_reject_the_same_tampered_signatures(self) -> None:
        for name, impl in IMPLEMENTATIONS:
            for i in range(10):
                seed, msg = derived(i)
                public, signature = impl.ed25519_public_key(seed), impl.ed25519_sign(seed, msg)
                for bit in (3, 250, 260, 505):
                    tampered = flip(signature, bit)
                    self.assertFalse(impl.ed25519_verify(public, msg, tampered), f"{name}: {i}, bit {bit}")
                    with self.assertRaises(InvalidSignature):
                        Ed25519PublicKey.from_public_bytes(public).verify(tampered, msg)


if __name__ == "__main__":
    if not HAVE_CRYPTOGRAPHY:
        print("note: the cryptography package is not installed; only the RFC 8032 checks run", file=sys.stderr)
    unittest.main(verbosity=2)
