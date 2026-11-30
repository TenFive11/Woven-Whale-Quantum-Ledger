#!/usr/bin/env python3
"""Time Ed25519 sign and (uncached) verify for the libcrypto and pure-Python backends of
run_p5_multiheight_testnet.py (change 31). usage: python3 -I speed.py <verification dir>"""
import hashlib
import sys
import time

sys.path.insert(0, sys.argv[1])
import run_p5_multiheight_testnet as m  # noqa: E402

lib = m._LIBCRYPTO
assert lib is not None, "libcrypto backend did not load"
seed, msg = hashlib.sha256(b"speed").digest(), b"x" * 120


def per_call(fn, n):
    t0 = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t0) / n * 1e6


pub = lib.public_key(seed)
sig = lib.sign(seed, msg)
rows = [
    ("sign", "openssl", per_call(lambda: lib.sign(seed, msg), 2000)),
    ("sign", "python", per_call(lambda: m.ed25519_sign(seed, msg), 100)),
    ("verify", "openssl", per_call(lambda: lib.verify(pub, msg, sig), 2000)),
    ("verify", "python (uncached)", per_call(lambda: m._ed25519_verify_uncached(pub, msg, sig), 100)),
]
print(f"cpus={m._usable_cpus()}")
for op, backend, us in rows:
    print(f"{op:7s} {backend:18s} {us:10.1f} us per call")
