#!/usr/bin/env python3
"""A P5 validator process of the pinned runner with a chosen Ed25519 verification policy (M3, the
strict-node harness; research only).

    python3 -I strict_node.py --policy legacy|strict|epoch:<E> [--identity-r]
                              --log <verdicts.jsonl> --bin <woven-strict-diff> --validator <cfg.json>

The runner (verification/run_p5_multiheight_testnet.py) is loaded through the pinned loader
(witness_m2/rig.py: sha256 checked, the exact bytes compiled) and never edited. Every runner path
verifies through one module function, ed25519_verify_any (runner 795-797; called at 819, 1829 and
2063), so the policy replaces that global in this process only; then run_validator_node(cfg) runs
unchanged.

Policies:
  legacy     the runner's own verifier (its selected arm), unchanged
  strict     the canonical boundary's production path (`woven-strict-diff --production`:
             admit_public_key, then verify), for every signature this node checks
  epoch:<E>  strict for consensus messages (VOTE and PROPOSAL bodies) of epoch >= E, legacy for
             everything else: the candidate cut-over rule "the verification policy is pinned per
             epoch", which every node applies to the same signed bytes alike
--identity-r makes this node's own signatures R = encode(identity), S = k*a mod L (the one
strict-only signature a member with an honest key can make; test_ed25519_strict_protocol.py).

Every verification call is logged as a JSON line {"k": sha256 of key|bytes|sig, "ok": verdict,
"policy": the policy applied, "reason": the boundary's reason (strict only), "site": caller,
"memo": whether the verdict came from the memo}, flushed at once (nodes are stopped with SIGTERM).
The boundary is called once per distinct input (it reads all of stdin before answering); the
verdict is memoized, and a memoized answer is logged with the first answer's policy and reason.

Stdlib only (with this repository's ed25519_strict and witness_m2 modules). Never run with -O.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from ed25519_strict import corpus, spec  # noqa: E402
from witness_m2 import rig  # noqa: E402

# Frames that are part of the verification plumbing, skipped when naming the caller.
_PLUMBING = {"verify_hex", "ed25519_verify_any", "policy_verify", "_verdict", "call_site"}


def identity_r_signature(seed: bytes, msg: bytes) -> bytes:
    """R = encode(O), S = k*a mod L with k = H(R || A || msg): valid under the cofactorless equation."""
    r_enc = spec.encode_point(spec.IDENTITY)
    a, _ = corpus.expand_seed(seed)
    k = spec.challenge(r_enc, corpus.public_key(seed), msg)
    return r_enc + ((k * a) % spec.L).to_bytes(32, "little")


def boundary_verdict(binary: str, pub: bytes, msg: bytes, sig: bytes) -> Tuple[bool, str]:
    """The canonical boundary's production-path verdict and reason on one input."""
    line = "\t".join(("B", "x", pub.hex(), msg.hex(), sig.hex())) + "\n"
    r = subprocess.run([binary, "--production"], input=line, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"woven-strict-diff --production exited {r.returncode}: {r.stderr[-500:]}")
    out = r.stdout.strip().split("\t")
    if len(out) != 3 or out[0] != "x" or out[1] not in ("0", "1"):
        raise RuntimeError(f"unexpected boundary output {r.stdout!r}")
    return out[1] == "1", out[2]


def consensus_epoch(msg: bytes) -> Optional[int]:
    """The epoch of a VOTE or PROPOSAL body (runner 1006-1011, 1058-1066), else None."""
    try:
        body = json.loads(msg.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if isinstance(body, dict) and body.get("type") in ("VOTE", "PROPOSAL") and isinstance(body.get("epoch"), int):
        return body["epoch"]
    return None


def parse_policy(text: str) -> Tuple[str, Optional[int]]:
    if text in ("legacy", "strict"):
        return text, None
    if text.startswith("epoch:") and text[6:].isdigit():
        return "epoch", int(text[6:])
    raise ValueError(f"unknown policy {text!r}")


def choose(policy: Tuple[str, Optional[int]], msg: bytes) -> str:
    """'strict' or 'legacy' for one signed body under the policy."""
    kind, start = policy
    if kind != "epoch":
        return kind
    ep = consensus_epoch(msg)
    return "strict" if ep is not None and start is not None and ep >= start else "legacy"


def make_verifier(policy: Tuple[str, Optional[int]], legacy: Callable[[bytes, bytes, bytes], bool],
                  strict: Callable[[bytes, bytes, bytes], Tuple[bool, str]],
                  log: Callable[[Dict[str, object]], None]) -> Callable[[bytes, bytes, bytes], bool]:
    """ed25519_verify_any under `policy`, memoized and logged once per distinct input."""
    memo: Dict[str, Tuple[bool, str, str]] = {}

    def policy_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
        pub, msg, sig = bytes(pub), bytes(msg), bytes(sig)
        k = hashlib.sha256(len(pub).to_bytes(4, "big") + pub + len(msg).to_bytes(4, "big") + msg + sig).hexdigest()
        hit = k in memo
        if not hit:
            applied = choose(policy, msg)
            if applied == "strict":
                ok, reason = strict(pub, msg, sig)
            else:
                ok, reason = bool(legacy(pub, msg, sig)), ""
            memo[k] = (ok, applied, reason)
        ok, applied, reason = memo[k]
        log({"k": k, "ok": ok, "policy": applied, "reason": reason, "site": call_site(), "memo": hit})
        return ok
    return policy_verify


def call_site() -> str:
    """The first runner frame above the verification plumbing, as name:line."""
    f = sys._getframe(1)
    while f is not None and f.f_code.co_name in _PLUMBING:
        f = f.f_back
    return f"{f.f_code.co_name}:{f.f_lineno}" if f is not None else "?"


def main(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--policy", required=True)
    ap.add_argument("--identity-r", action="store_true")
    ap.add_argument("--log", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--validator", required=True)
    a = ap.parse_args(argv)
    policy = parse_policy(a.policy)
    binary = str(Path(a.bin).resolve())
    assert Path(binary).is_file(), binary

    m = rig.load_runner()
    cfg = json.loads(Path(a.validator).read_text(encoding="utf-8"))
    me = cfg["validator_id"]
    logf = open(a.log, "a", encoding="utf-8")  # noqa: SIM115  (kept open for the process's life)

    def log(row: Dict[str, object]) -> None:
        logf.write(json.dumps(dict(row, node=me), sort_keys=True) + "\n")
        logf.flush()

    m.ed25519_verify_any = make_verifier(policy, m.ed25519_verify_any,
                                         lambda p, s_msg, s: boundary_verdict(binary, p, s_msg, s), log)
    if a.identity_r:
        original_sign = m.Ed25519Keyring.sign_hex

        def sign_hex(self, vid: str, msg: bytes) -> str:
            if vid == me:
                return identity_r_signature(self._seeds[vid], msg).hex()
            return original_sign(self, vid, msg)
        m.Ed25519Keyring.sign_hex = sign_hex
    try:
        return m.run_validator_node(a.validator)
    finally:
        logf.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
