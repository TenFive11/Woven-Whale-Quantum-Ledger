#!/usr/bin/env python3
"""Checks of three numerical claims in the Revision 3 uploads of 2026-11-25, written here from
the claims' own definitions (nothing from the uploads is executed).

1. Ed25519 (O12): the pure-Python verifier and OpenSSL's libcrypto, called directly, on the
   identity point under three encodings, with R = identity and S = 0 (the ruling's fixture).
2. Dark flow: Warp at (+1,0),(+1,0),(-1,0),(-1,0), Weft at (0,+1),(0,+1),(0,-1),(0,-1); every
   one of the 2^8 sets of live validators; how many lack a product quorum (3 of 4 on each axis)
   and how many of those have a zero dipole (sum of live positions), and the share weighted by
   independent unavailability p = 1/100.
3. CPC gate: weights (geo 20, bio 25, inv 25, env 20, mesh 10), threshold 70.
   Three states (pass, fail, missing): ACCEPT iff every mandatory passes and the passed weight
   reaches 70; REJECT iff a mandatory fails or passed + missing weight is below 70; MU otherwise.
   Four states (pass, fail, missing_documented, missing_silent), CPC_ASSESSMENT_R2 section 3: a
   mandatory fail or a mandatory silent is REJECT; then U = passed + documented + optional
   silent weight below 70 is REJECT; ACCEPT iff every mandatory passes and the passed weight
   reaches 70; MU otherwise. Also the equal-weight 4-of-5 rule (80 %) in three states.

    python3 -I r3_checks.py <verification dir>
"""
from __future__ import annotations

import ctypes.util
import json
import sys
from collections import Counter
from fractions import Fraction
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import run_p5_multiheight_testnet as m  # noqa: E402

out: dict = {}

# 1. Ed25519
ossl = m.LibcryptoEd25519(ctypes.util.find_library("crypto"))
_lib = ctypes.CDLL(ctypes.util.find_library("crypto"))
_lib.OpenSSL_version.restype = ctypes.c_char_p
out["openssl_version"] = _lib.OpenSSL_version(0).decode()
sig = (1).to_bytes(32, "little") + bytes(32)
keys = {"identity": 1, "identity_noncanonical_y": 2 ** 255 - 18, "identity_negative_zero": 1 + 2 ** 255}
out["ed25519"] = {name: {"python": m._ed25519_verify_uncached(k.to_bytes(32, "little"), b"local audit", sig),
                         "openssl": ossl.verify(k.to_bytes(32, "little"), b"local audit", sig)}
                  for name, k in keys.items()}

# 2. Dark flow
pos = ((1, 0), (1, 0), (-1, 0), (-1, 0), (0, 1), (0, 1), (0, -1), (0, -1))
lack, invisible = Counter(), Counter()
for live in product((0, 1), repeat=8):
    if sum(live[:4]) >= 3 and sum(live[4:]) >= 3:
        continue
    down = 8 - sum(live)
    lack[down] += 1
    if all(sum(b * v[j] for b, v in zip(live, pos)) == 0 for j in (0, 1)):
        invisible[down] += 1
p = Fraction(1, 100)
weigh = lambda c: sum(n * p ** k * (1 - p) ** (8 - k) for k, n in c.items())
a, b = weigh(lack), weigh(invisible)
out["darkflow"] = {"lacking": sum(lack.values()), "invisible": sum(invisible.values()),
                   "unweighted": str(Fraction(sum(invisible.values()), sum(lack.values()))),
                   "stall_probability": str(a), "invisible_probability": str(b),
                   "weighted_share": str(b / a), "weighted_share_percent": round(100 * float(b / a), 6),
                   "lacking_by_down": dict(sorted(lack.items())), "invisible_by_down": dict(sorted(invisible.items()))}

# 3. CPC
W = {"geo": 20, "bio": 25, "inv": 25, "env": 20, "mesh": 10}
S = list(W)


def three(states: dict, mandatory: tuple, theta: int = 70) -> str:
    passed = sum(W[k] for k in S if states[k] == "pass")
    upper = passed + sum(W[k] for k in S if states[k] == "missing")
    if any(states[k] == "fail" for k in mandatory) or upper < theta:
        return "REJECT"
    if all(states[k] == "pass" for k in mandatory) and passed >= theta:
        return "ACCEPT"
    return "MU_MISSING"


def equal80(states: dict) -> str:
    passed = sum(states[k] == "pass" for k in S)
    missing = sum(states[k] == "missing" for k in S)
    return "ACCEPT" if passed >= 4 else ("REJECT" if passed + missing < 4 else "MU_MISSING")


def four(states: dict, mandatory: tuple, theta: int = 70) -> str:
    if any(states[k] == "fail" for k in mandatory):
        return "REJECT"
    if any(states[k] == "missing_silent" for k in mandatory):
        return "REJECT"
    passed = sum(W[k] for k in S if states[k] == "pass")
    upper = passed + sum(W[k] for k in S if states[k] == "missing_documented"
                         or (states[k] == "missing_silent" and k not in mandatory))
    if upper < theta:
        return "REJECT"
    if all(states[k] == "pass" for k in mandatory) and passed >= theta:
        return "ACCEPT"
    return "MU_MISSING"


tri = [dict(zip(S, x)) for x in product(("pass", "fail", "missing"), repeat=5)]
quad = [dict(zip(S, x)) for x in product(("pass", "fail", "missing_documented", "missing_silent"), repeat=5)]
out["cpc"] = {
    "three_equal_4_of_5": dict(Counter(map(equal80, tri))),
    "three_weighted_70": dict(Counter(three(x, ()) for x in tri)),
    "three_weighted_70_geo_env": dict(Counter(three(x, ("geo", "env")) for x in tri)),
    "three_weighted_70_bio_env": dict(Counter(three(x, ("bio", "env")) for x in tri)),
    "four_weighted_70": dict(Counter(four(x, ()) for x in quad)),
    "four_weighted_70_geo_env": dict(Counter(four(x, ("geo", "env")) for x in quad)),
}
print(json.dumps(out, indent=2, sort_keys=True))
