#!/usr/bin/env python3
"""The legacy Ed25519 backends on the WOVEN-ED25519-STRICT-1 corpus (M3-02 harness).

    python3 -I verification/ed25519_strict/legacy.py --write    measure, write divergences.json
    python3 -I verification/ed25519_strict/legacy.py --check    measure, exit 1 if the record differs

TEST TOOLING ONLY. The legacy backends are the pinned runner's
(verification/run_p5_multiheight_testnet.py), loaded read-only through the repository's pinned loader
(verification/witness_m2/rig.py `load_runner`, which checks sha256 7fa457b6...eb9d and compiles the
hashed bytes). Nothing in the runner is changed; it keeps its legacy verification (owner ruling
2026-11-30, M3), and it is never made to pass.

Arms:
  runner_python     the runner's pure-Python verifier, `_ed25519_verify_uncached` (lines 668-680;
                    `ed25519_verify` is the same function behind a memo)
  runner_libcrypto  the runner's `LibcryptoEd25519.verify` (OpenSSL EVP_DigestVerify through ctypes,
                    lines 751-765): the runner's selected instance when it selected OpenSSL, else a new
                    instance on `ctypes.util.find_library("crypto")`; skipped, with the reason, only
                    when libcrypto cannot load
Text vectors reach both arms through `bytes.fromhex`, as the runner reads hex keys and signatures
(lines 815-818, 1829, 2063); a ValueError is a rejection.

The record (divergences.json) lists every (vector, arm) where the arm accepts and the strict model
rejects, grouped by corpus family and strict reason, with the reviewed rationale of each reason, and
pins the environment it was measured in.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import json
import os
import platform
import ssl
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from ed25519_strict import spec
else:
    from . import spec

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
CORPUS_PATH = HERE / "corpus.json"
RECORD_PATH = HERE / "divergences.json"

ARM_DESCRIPTIONS = {
    "runner_python": "pinned runner _ed25519_verify_uncached (pure-Python RFC 8032, cofactorless; lines 668-680)",
    "runner_libcrypto": "pinned runner LibcryptoEd25519.verify (OpenSSL EVP_DigestVerify via ctypes; lines 751-765)",
}

RULE = ("D_strict is a subset of D_legacy (owner ruling 2026-11-30, Phase 3 item 2): inside the strict "
        "domain the legacy backends must agree; every input a legacy backend accepts and the strict policy "
        "rejects is an intentional security-strengthening divergence listed here; the pinned oracle is "
        "never modified to pass")

# Reviewed rationale per strict reason. A divergence whose reason has no entry is recorded as
# UNREVIEWED and fails test_ed25519_strict_legacy.py until a person writes one.
RATIONALE = {
    spec.A_IDENTITY: (
        "A = O, the identity, as the public key. With R = O and S = 0 the equation [0]B = O + [k]O holds "
        "for every message, so the key verifies anything (the archive's disagreement, O12). The profile "
        "rejects an identity A whatever a backend does (03_M3 section 2)."),
    spec.R_IDENTITY: (
        "R = O. RFC 8032 lets S = k*a make it valid; the profile deliberately rejects it and such "
        "signatures fail closed (03_M3 section 2: stricter than the base RFC rules)."),
    spec.A_NOT_PRIME_ORDER: (
        "A has a nonzero torsion component (small or mixed order). Such a key satisfies the cofactorless "
        "equation for the messages whose k kills the torsion part, verdicts then depend on the backend's "
        "equation form, and a small-order key binds no signer. [L]A = O removes the whole class, not only "
        "small-order points (03_M3 section 2)."),
    spec.R_NOT_PRIME_ORDER: (
        "R has a nonzero torsion component; acceptance would depend on the backend's cofactor convention."),
    spec.A_Y_OUT_OF_RANGE: (
        "A non-canonical key encoding with y >= p: one key gets several byte strings, so key identity, "
        "duplicate-key checks, cache keys and the hashed A bytes become ambiguous. The profile requires "
        "the canonical encoding."),
    spec.A_NEGATIVE_ZERO: (
        "A non-canonical key encoding with x = 0 and the sign bit set (negative zero): a second byte string "
        "for the identity or the order-2 point."),
    spec.R_Y_OUT_OF_RANGE: "A non-canonical R encoding with y >= p (signature malleability).",
    spec.R_NEGATIVE_ZERO: "A non-canonical R encoding with x = 0 and the sign bit set (signature malleability).",
    spec.HEX_KEY_MALFORMED: (
        "Key text that bytes.fromhex reads but that is not exactly 64 ASCII hex digits (whitespace between "
        "or around bytes): several texts name one key. New versioned hex fields admit exactly 2n hex "
        "digits (03_M3 section 3); the existing reference-format inputs keep their own text rule, unchanged."),
    spec.HEX_SIG_MALFORMED: (
        "Signature text that bytes.fromhex reads but that is not exactly 128 ASCII hex digits (whitespace "
        "between or around bytes). Same rule as for keys."),
}


def call(fn: Callable[[bytes, bytes, bytes], bool], key: bytes, msg: bytes, sig: bytes) -> bool:
    """A verifier's verdict; an exception is a rejection."""
    try:
        got = fn(key, msg, sig)
    except Exception:  # noqa: BLE001 - a legacy verifier that raises has not accepted
        return False
    assert got is True or got is False, got
    return got


def _libcrypto_version(lc) -> Tuple[Optional[str], Optional[str]]:
    """(OpenSSL_version(0), path) of the library a LibcryptoEd25519 instance uses. A fresh function
    object is taken from the library, so the runner's own attributes are untouched."""
    lib = lc._lib
    fn = lib["OpenSSL_version"]
    fn.restype, fn.argtypes = ctypes.c_char_p, [ctypes.c_int]
    path = lib._name
    try:   # the file the dynamic loader actually mapped, where dladdr exists
        class _DlInfo(ctypes.Structure):
            _fields_ = [("dli_fname", ctypes.c_char_p), ("dli_fbase", ctypes.c_void_p),
                        ("dli_sname", ctypes.c_char_p), ("dli_saddr", ctypes.c_void_p)]
        dladdr = ctypes.CDLL(None).dladdr
        dladdr.restype, dladdr.argtypes = ctypes.c_int, [ctypes.c_void_p, ctypes.POINTER(_DlInfo)]
        info = _DlInfo()
        if dladdr(ctypes.cast(fn, ctypes.c_void_p), ctypes.byref(info)) and info.dli_fname:
            path = info.dli_fname.decode("utf-8", "surrogateescape")
    except (AttributeError, OSError):
        pass
    return fn(0).decode("ascii"), path


class Backends:
    def __init__(self) -> None:
        verification = HERE.parent
        if str(verification) not in sys.path:
            sys.path.insert(0, str(verification))
        from witness_m2 import rig   # the pinned loader

        self.runner = rig.load_runner()
        assert self.runner._woven_verified_sha256 == rig.PIN_SHA256
        self.arms: Dict[str, Callable[[bytes, bytes, bytes], bool]] = {}
        self.skipped: Dict[str, str] = {}
        self.arms["runner_python"] = self.runner._ed25519_verify_uncached
        lc = self.runner._LIBCRYPTO
        if lc is None:
            path = ctypes.util.find_library("crypto")
            try:
                if path is None:
                    raise OSError("ctypes.util.find_library('crypto') found no libcrypto")
                lc = self.runner.LibcryptoEd25519(path)
            except (OSError, AttributeError, RuntimeError) as e:
                lc = None
                self.skipped["runner_libcrypto"] = f"{type(e).__name__}: {e}"
        version, lib_path = (None, None)
        if lc is not None:
            self.arms["runner_libcrypto"] = lc.verify
            version, lib_path = _libcrypto_version(lc)
        self.env = {
            "python": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "machine": platform.machine(),
            "runner_sha256": self.runner._woven_verified_sha256,
            "backend_selected": self.runner.ED25519_BACKEND,
            "WOVEN_ED25519_BACKEND": os.environ.get("WOVEN_ED25519_BACKEND", "(unset)"),
            "libcrypto_openssl_version": version,
            "libcrypto_path": lib_path,
            "ssl_module_openssl_version": ssl.OPENSSL_VERSION,
        }


def load_backends() -> Backends:
    return Backends()


def _from_hex(text: str) -> Optional[bytes]:
    try:
        return bytes.fromhex(text)
    except (ValueError, TypeError):
        return None


def measure(vectors: List[Dict], arms: Dict[str, Callable]) -> Dict[str, Dict[str, bool]]:
    """{vector id: {arm: accepted}}."""
    out: Dict[str, Dict[str, bool]] = {}
    for v in vectors:
        msg = bytes.fromhex(v["msg_hex"])
        if v["layer"] == "bytes":
            key, sig = bytes.fromhex(v["key_hex"]), bytes.fromhex(v["sig_hex"])
        else:
            key, sig = _from_hex(v["key_text"]), _from_hex(v["sig_text"])
        if key is None or sig is None:
            out[v["id"]] = {arm: False for arm in arms}
        else:
            out[v["id"]] = {arm: call(fn, key, msg, sig) for arm, fn in arms.items()}
    return out


def divergence_pairs(vectors: List[Dict], results: Dict[str, Dict[str, bool]]) -> Set[Tuple[str, str]]:
    """(vector id, arm) where the arm accepts and the strict model rejects."""
    return {(v["id"], arm) for v in vectors if not v["expect"]["accept"]
            for arm, ok in results[v["id"]].items() if ok}


def unexpected_pairs(vectors: List[Dict], results: Dict[str, Dict[str, bool]]) -> Set[Tuple[str, str]]:
    """(vector id, arm) where the strict model accepts and the arm rejects: must be empty."""
    return {(v["id"], arm) for v in vectors if v["expect"]["accept"]
            for arm, ok in results[v["id"]].items() if not ok}


def recorded_pairs(record: Dict) -> Set[Tuple[str, str]]:
    return {(vid, arm) for c in record["classes"] for arm, ids in c["accepted_by"].items() for vid in ids}


ENV_KEYS = ("python", "runner_sha256", "backend_selected", "WOVEN_ED25519_BACKEND", "libcrypto_openssl_version")


def same_environment(recorded: Dict, here: Dict) -> bool:
    return all(recorded.get(k) == here.get(k) for k in ENV_KEYS)


def make_record(doc: Dict, backends: Backends, results: Dict[str, Dict[str, bool]], corpus_bytes: bytes) -> Dict:
    vectors = doc["vectors"]
    by_id = {v["id"]: v for v in vectors}
    groups: Dict[Tuple[str, str], Dict[str, List[str]]] = {}
    for vid, arm in sorted(divergence_pairs(vectors, results)):
        v = by_id[vid]
        groups.setdefault((v["family"], v["expect"]["reason"]), {}).setdefault(arm, []).append(vid)
    classes = []
    for (family, reason), accepted_by in sorted(groups.items()):
        classes.append({
            "family": family,
            "strict_reason": reason,
            "count": sum(len(ids) for ids in accepted_by.values()),
            "accepted_by": {arm: sorted(ids) for arm, ids in sorted(accepted_by.items())},
            "rationale": RATIONALE.get(reason, f"UNREVIEWED: no reviewed rationale for {reason}"),
        })
    summary = {}
    for arm in sorted(backends.arms):
        summary[arm] = {
            "vectors": len(vectors),
            "legacy_accepts": sum(1 for v in vectors if results[v["id"]][arm]),
            "strict_accepts": sum(1 for v in vectors if v["expect"]["accept"]),
            "divergences_legacy_accepts_strict_rejects": sum(
                1 for v in vectors if results[v["id"]][arm] and not v["expect"]["accept"]),
            "unexpected_strict_accepts_legacy_rejects": sum(
                1 for v in vectors if v["expect"]["accept"] and not results[v["id"]][arm]),
        }
    by_reason: Dict[str, Dict[str, int]] = {}
    for c in classes:
        for arm, ids in c["accepted_by"].items():
            by_reason.setdefault(c["strict_reason"], {}).setdefault(arm, 0)
            by_reason[c["strict_reason"]][arm] += len(ids)
    return {
        "policy": spec.POLICY_ID,
        "policy_version": spec.POLICY_VERSION,
        "rule": RULE,
        "corpus_sha256": hashlib.sha256(corpus_bytes).hexdigest(),
        "environment": backends.env,
        "arms": {a: ARM_DESCRIPTIONS[a] for a in sorted(backends.arms)},
        "skipped_arms": dict(sorted(backends.skipped.items())),
        "summary": summary,
        "divergences_by_reason": {r: dict(sorted(a.items())) for r, a in sorted(by_reason.items())},
        "classes": classes,
    }


def render(record: Dict) -> str:
    return json.dumps(record, indent=1, sort_keys=True, ensure_ascii=True) + "\n"


def main(argv: List[str]) -> int:
    if argv not in (["--write"], ["--check"]):
        print(__doc__.split("\n\n")[1])
        return 2
    corpus_bytes = CORPUS_PATH.read_bytes()
    doc = json.loads(corpus_bytes)
    backends = load_backends()
    for name, why in backends.skipped.items():
        print(f"SKIP {name}: {why}")
    results = measure(doc["vectors"], backends.arms)
    bad = unexpected_pairs(doc["vectors"], results)
    if bad:
        print("UNEXPECTED SEMANTIC DIVERGENCE (strict accepts, legacy rejects):", sorted(bad))
        return 3
    record = make_record(doc, backends, results, corpus_bytes)
    text = render(record)
    for c in record["classes"]:
        print(f"{c['family']:28s} {c['strict_reason']:22s} " +
              " ".join(f"{a}={len(i)}" for a, i in c["accepted_by"].items()))
    if argv == ["--write"]:
        RECORD_PATH.write_text(text, encoding="utf-8")
        print(f"wrote {RECORD_PATH}")
        return 0
    same = RECORD_PATH.exists() and RECORD_PATH.read_text(encoding="utf-8") == text
    print("divergences.json matches" if same else "divergences.json DIFFERS")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
