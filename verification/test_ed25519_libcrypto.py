#!/usr/bin/env python3
"""Change 31 of run_p5_multiheight_testnet.py: Ed25519 by OpenSSL's libcrypto through ctypes.

Checked: RFC 8032 section 7.1 tests 1 to 3; byte-for-byte agreement with the pure-Python code on
200 derived keys and messages (both directions of verification); rejection of a flipped bit in the
message, signature or key, of wrong lengths, and of S + L (RFC 8032 section 5.1.7); backend choice
by WOVEN_ED25519_BACKEND; and that the keyring signs with libcrypto when it is selected.
What this does not show: that OpenSSL's code is constant-time. That is OpenSSL's claim for its
curve25519 code, not something a test here can establish.

    python3 -I verification/test_ed25519_libcrypto.py
"""
from __future__ import annotations

import ctypes.util
import hashlib
import os
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_p5_multiheight_testnet as m  # noqa: E402

L = 2 ** 252 + 27742317777372353535851937790883648493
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
LIBPATH = ctypes.util.find_library("crypto")


def flip(data: bytes, bit: int) -> bytes:
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


@unittest.skipIf(LIBPATH is None, "no libcrypto on this machine")
class LibcryptoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ossl = m.LibcryptoEd25519(LIBPATH)

    def test_rfc8032(self) -> None:
        for sk, pk, msg, sig in RFC8032:
            sk_b, pk_b, msg_b, sig_b = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
            self.assertEqual(self.ossl.public_key(sk_b), pk_b)
            self.assertEqual(self.ossl.sign(sk_b, msg_b), sig_b)
            self.assertTrue(self.ossl.verify(pk_b, msg_b, sig_b))

    def test_agrees_with_the_pure_python_code(self) -> None:
        for i in range(200):
            seed = hashlib.sha256(b"seed%d" % i).digest()
            msg = hashlib.sha512(b"msg%d" % i).digest() * (i % 3) + bytes([i % 256]) * (i % 7)
            pub = self.ossl.public_key(seed)
            self.assertEqual(pub, m.ed25519_public_key(seed))
            sig = self.ossl.sign(seed, msg)
            self.assertEqual(sig, m.ed25519_sign(seed, msg))
            self.assertTrue(m._ed25519_verify_uncached(pub, msg, sig))
            self.assertTrue(self.ossl.verify(pub, msg, sig))

    def test_rejections(self) -> None:
        seed = bytes(range(32))
        msg = b"woven"
        pub, sig = self.ossl.public_key(seed), self.ossl.sign(seed, msg)
        for bit in (0, 7, 100, 255, 256, 511):
            self.assertFalse(self.ossl.verify(pub, msg, flip(sig, bit)), f"signature bit {bit}")
        for bit in (0, 33, 255):
            self.assertFalse(self.ossl.verify(flip(pub, bit), msg, sig), f"key bit {bit}")
        self.assertFalse(self.ossl.verify(pub, b"wovem", sig))
        self.assertFalse(self.ossl.verify(pub, msg, sig[:63]))
        self.assertFalse(self.ossl.verify(pub, msg, sig + b"\x00"))
        self.assertFalse(self.ossl.verify(pub[:31], msg, sig))
        s_plus_l = (int.from_bytes(sig[32:], "little") + L).to_bytes(32, "little")
        self.assertFalse(self.ossl.verify(pub, msg, sig[:32] + s_plus_l), "S + L must be refused")
        self.assertFalse(m._ed25519_verify_uncached(pub, msg, sig[:32] + s_plus_l))
        with self.assertRaises(ValueError):
            self.ossl.sign(seed[:31], msg)

    def test_keyring_uses_the_selected_backend(self) -> None:
        self.assertEqual(m.ED25519_BACKEND, "openssl", "libcrypto loads here, so it is the default")
        kr = m.Ed25519Keyring(("w1",))
        sig = kr.sign_hex("w1", b"x")
        self.assertEqual(sig, m.ed25519_sign(kr._seeds["w1"], b"x").hex())
        self.assertTrue(kr.verify_hex("w1", b"x", sig))
        self.assertFalse(kr.verify_hex("w1", b"y", sig))


class BackendChoiceTest(unittest.TestCase):
    def backend(self, value: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, WOVEN_ED25519_BACKEND=value)
        return subprocess.run([sys.executable, "-I", "-c",
                               f"import sys; sys.path.insert(0, {str(HERE)!r}); import run_p5_multiheight_testnet as m; "
                               "print(m.ED25519_BACKEND)"], env=env, capture_output=True, text=True, timeout=60)

    def test_python_can_be_forced(self) -> None:
        self.assertEqual(self.backend("python").stdout.strip(), "python")

    @unittest.skipIf(LIBPATH is None, "no libcrypto on this machine")
    def test_openssl_can_be_required(self) -> None:
        self.assertEqual(self.backend("openssl").stdout.strip(), "openssl")

    def test_unknown_backend_is_refused(self) -> None:
        r = self.backend("sodium")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("WOVEN_ED25519_BACKEND", r.stderr)


if __name__ == "__main__":
    unittest.main()
