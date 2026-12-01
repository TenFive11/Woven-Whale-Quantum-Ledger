#!/usr/bin/env python3
"""M3-10: the Rust boundary (M3-07) against the specification model and the pinned reference.

    python3 -I verification/test_ed25519_strict_rust.py        (stdlib only; never with -O)

Three verifiers, one corpus (verification/ed25519_strict/corpus.json, 3028 vectors):
  - the specification model, verification/ed25519_strict/spec.py (a test oracle only); its verdict
    and reason are the corpus's `expect` fields;
  - the Rust boundary, `woven_kernel::strict` (ed25519-dalek verify_strict plus the explicit admission
    predicates), driven through the conformance binary `woven-strict-diff`;
  - the pinned reference (verification/run_p5_multiheight_testnet.py, sha256 7fa457b6...eb9d), its
    pure-Python and libcrypto verifiers, loaded read-only through verification/ed25519_strict/legacy.py.

What must hold:
  - the Rust boundary gives the model's verdict AND reason on every vector: zero disagreements;
  - its reason codes are the model's, one to one, and its clause order is the model's;
  - on the supported domain D_strict within D_legacy: every vector the Rust boundary accepts, each
    loaded legacy arm accepts (measured here); every input a legacy arm accepts and the boundary
    rejects is a recorded intentional divergence (divergences.json), rejected at its recorded reason;
  - the conformance binary fails closed on a malformed input line;
  - the production path (`--production`: the hex-field rule, `admit_public_key`, then the signature
    clauses `verify` applies) gives the model's verdict on every vector, and a reason that is one of
    the clauses the vector fails (admission runs the A clauses first; review M3-07 m-4).

The binary: WOVEN_STRICT_DIFF_BIN names it; otherwise this test builds it with
`cargo build --locked --release -p woven-kernel --bin woven-strict-diff` from kernel/ (so that
kernel/.cargo/config.toml selects the serial backend, SEC-EX-2026-001) and takes the executable path
from cargo's own JSON messages. A failed build is a failure, never a skip.

Binary protocol (stdin, one vector per line, tab-separated):
  B <id> <key hex> <msg hex> <sig hex>                 bytes layer
  T <id> <key text as UTF-8, hex> <msg hex> <sig text as UTF-8, hex>   text layer
stdout, one line per vector: <id> <1|0> <REASON>. `--policy` prints the policy identifier,
`--reasons` the reason codes, `--clauses` the clauses in evaluation order with their reasons.
`--production` reads the same input and answers through the production path.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

assert __debug__, "run without -O: the checks are asserts"

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
KERNEL = REPO / "kernel"
sys.path.insert(0, str(HERE))
from ed25519_strict import legacy, spec  # noqa: E402

CORPUS_FILE = HERE / "ed25519_strict" / "corpus.json"
RECORD_FILE = HERE / "ed25519_strict" / "divergences.json"
BIN_NAME = "woven-strict-diff"

# The model's clause names (spec.CLAUSES) and the reason each reports, from the policy's section 3.
CLAUSE_REASONS = {
    "key_length": spec.KEY_LENGTH, "sig_length": spec.SIG_LENGTH,
    "a_y_range": spec.A_Y_OUT_OF_RANGE, "a_on_curve": spec.A_NOT_ON_CURVE,
    "a_negative_zero": spec.A_NEGATIVE_ZERO, "a_reencoding": spec.A_REENCODING_MISMATCH,
    "r_y_range": spec.R_Y_OUT_OF_RANGE, "r_on_curve": spec.R_NOT_ON_CURVE,
    "r_negative_zero": spec.R_NEGATIVE_ZERO, "r_reencoding": spec.R_REENCODING_MISMATCH,
    "s_range": spec.S_OUT_OF_RANGE, "a_not_identity": spec.A_IDENTITY, "r_not_identity": spec.R_IDENTITY,
    "a_prime_order": spec.A_NOT_PRIME_ORDER, "r_prime_order": spec.R_NOT_PRIME_ORDER,
    "equation": spec.EQUATION,
}

_STATE = {}


def build_binary() -> Path:
    """The conformance binary: WOVEN_STRICT_DIFF_BIN, or a locked release build from kernel/."""
    named = os.environ.get("WOVEN_STRICT_DIFF_BIN")
    if named:
        path = Path(named)
        assert path.is_file(), f"WOVEN_STRICT_DIFF_BIN={named} is not a file"
        return path
    r = subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", "woven-kernel", "--bin", BIN_NAME,
         "--message-format=json-render-diagnostics"],
        cwd=KERNEL, capture_output=True, text=True, check=False, timeout=1800)
    assert r.returncode == 0, f"cargo build of {BIN_NAME} failed ({r.returncode}):\n{r.stderr[-3000:]}"
    exe = None
    for line in r.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == BIN_NAME:
            exe = msg.get("executable")
    assert exe, f"cargo reported no executable for {BIN_NAME}"
    return Path(exe)


def binary_path() -> Path:
    if "bin" not in _STATE:
        _STATE["bin"] = build_binary()
    return _STATE["bin"]


def run_binary(args, stdin=""):
    return subprocess.run([str(binary_path()), *args], input=stdin, capture_output=True, text=True,
                          check=False, timeout=900)


def vector_line(v) -> str:
    if v["layer"] == "text":
        key = v["key_text"].encode("utf-8", "surrogatepass").hex()
        sig = v["sig_text"].encode("utf-8", "surrogatepass").hex()
        return "\t".join(("T", v["id"], key, v["msg_hex"], sig))
    return "\t".join(("B", v["id"], v["key_hex"], v["msg_hex"], v["sig_hex"]))


def state():
    if "rust" not in _STATE:
        doc = json.loads(CORPUS_FILE.read_text(encoding="utf-8"))
        _STATE["doc"] = doc
        stdin = "".join(vector_line(v) + "\n" for v in doc["vectors"])
        r = run_binary([], stdin)
        assert r.returncode == 0, f"{BIN_NAME} exited {r.returncode}: {r.stderr[-2000:]}"
        rust = {}
        for line in r.stdout.splitlines():
            vid, acc, reason = line.split("\t")
            assert vid not in rust, f"duplicate output for {vid}"
            assert acc in ("0", "1"), line
            rust[vid] = (acc == "1", reason)
        _STATE["rust"] = rust
        r = run_binary(["--production"], stdin)
        assert r.returncode == 0, f"{BIN_NAME} --production exited {r.returncode}: {r.stderr[-2000:]}"
        prod = {}
        for line in r.stdout.splitlines():
            vid, acc, reason = line.split("\t")
            assert vid not in prod and acc in ("0", "1"), line
            prod[vid] = (acc == "1", reason)
        _STATE["production"] = prod
        _STATE["record"] = json.loads(RECORD_FILE.read_text(encoding="utf-8"))
    return _STATE


def legacy_state():
    s = state()
    if "legacy" not in s:
        backends = legacy.load_backends()
        for line in legacy.skip_banner(backends):
            print(line, file=sys.stderr)
        accepted = [v for v in s["doc"]["vectors"] if s["rust"].get(v["id"], (False, ""))[0]]
        s["legacy"] = (backends, accepted, legacy.measure(accepted, backends.arms))
    return s["legacy"]


class Binary(unittest.TestCase):
    def test_policy_identifier(self):
        r = run_binary(["--policy"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), spec.POLICY_ID)

    def test_reason_codes_are_the_models_one_to_one(self):
        r = run_binary(["--reasons"])
        self.assertEqual(r.returncode, 0, r.stderr)
        codes = r.stdout.split()
        self.assertEqual(len(codes), len(set(codes)), "a reason code is listed twice")
        self.assertEqual(codes, list(spec.REASONS))

    def test_clause_order_is_the_models(self):
        r = run_binary(["--clauses"])
        self.assertEqual(r.returncode, 0, r.stderr)
        got = [tuple(line.split("\t")) for line in r.stdout.splitlines()]
        want = [(name, CLAUSE_REASONS[name]) for name, _fn in spec.CLAUSES]
        self.assertEqual(got, want)

    def test_a_malformed_line_fails_closed(self):
        good = vector_line(state()["doc"]["vectors"][0])
        for bad in ("X\tid\t00\t00\t00", "B\tid\tzz\t00\t00", "B\tid\t00\t00", good + "\textra",
                    "B\tid\t0\t00\t00"):
            r = run_binary([], good + "\n" + bad + "\n")
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertTrue(r.stderr.strip(), bad)


class Differential(unittest.TestCase):
    def test_every_vector_has_the_models_verdict_and_reason(self):
        s = state()
        vectors = s["doc"]["vectors"]
        self.assertEqual(len(vectors), 3028)
        self.assertEqual(sorted(s["rust"]), sorted(v["id"] for v in vectors), "outputs and vectors differ")
        bad = []
        for v in vectors:
            want = (v["expect"]["accept"], v["expect"]["reason"])
            got = s["rust"][v["id"]]
            if got != want:
                bad.append((v["id"], v["family"], want, got))
        for row in bad[:20]:
            print("DISAGREEMENT", row)
        self.assertEqual(bad, [], f"UNEXPECTED SEMANTIC DIVERGENCE: {len(bad)} vectors where the Rust "
                                  "boundary and the specification model disagree")

    def test_every_reason_is_exercised(self):
        """Each reason the corpus expects is produced by the boundary (the two re-encoding reasons
        never fire first; strict-policy.md section 3)."""
        s = state()
        seen = {reason for _acc, reason in s["rust"].values()}
        expected = {v["expect"]["reason"] for v in s["doc"]["vectors"]}
        self.assertEqual(seen, expected)
        self.assertEqual(set(spec.REASONS) - seen, {spec.A_REENCODING_MISMATCH, spec.R_REENCODING_MISMATCH})

    def test_accept_count(self):
        s = state()
        self.assertEqual(sum(acc for acc, _ in s["rust"].values()),
                         sum(v["expect"]["accept"] for v in s["doc"]["vectors"]))


class ProductionPath(unittest.TestCase):
    def test_every_vector_has_the_models_verdict(self):
        s = state()
        vectors = s["doc"]["vectors"]
        self.assertEqual(sorted(s["production"]), sorted(v["id"] for v in vectors))
        bad, same_reason = [], 0
        for v in vectors:
            acc, reason = s["production"][v["id"]]
            allowed = {v["expect"]["reason"], *v["violations"]}
            if acc != v["expect"]["accept"] or reason not in allowed:
                bad.append((v["id"], v["family"], (v["expect"]["accept"], v["expect"]["reason"]), (acc, reason)))
            same_reason += reason == v["expect"]["reason"]
        for row in bad[:20]:
            print("DISAGREEMENT (production)", row)
        print(f"production path: {len(vectors) - len(bad)} of {len(vectors)} agree; "
              f"{same_reason} with the model's first reason", file=sys.stderr)
        self.assertEqual(bad, [], f"UNEXPECTED SEMANTIC DIVERGENCE: {len(bad)} vectors where the production "
                                  "path and the specification model disagree")

    def test_production_accepts_are_the_conformance_accepts(self):
        s = state()
        self.assertEqual({vid for vid, (acc, _) in s["production"].items() if acc},
                         {vid for vid, (acc, _) in s["rust"].items() if acc})


class SupportedDomain(unittest.TestCase):
    def test_rust_accepts_imply_legacy_accepts(self):
        """D_strict within D_legacy, measured: each loaded legacy arm accepts every vector the
        boundary accepts (the text layer reaches the arms through bytes.fromhex)."""
        backends, accepted, results = legacy_state()
        self.assertGreaterEqual(len(accepted), 2200)
        self.assertIn("runner_python", backends.arms)
        bad = [(vid, arm) for vid, arms in results.items() for arm, ok in arms.items() if not ok]
        self.assertEqual(bad, [], "UNEXPECTED SEMANTIC DIVERGENCE: the Rust boundary accepts, a legacy arm rejects")

    def test_recorded_divergences_are_rejected_at_their_reason(self):
        s = state()
        classes = s["record"]["classes"]
        self.assertEqual(s["record"]["policy"], spec.POLICY_ID)
        n = 0
        for c in classes:
            for ids in c["accepted_by"].values():
                for vid in ids:
                    n += 1
                    self.assertEqual(s["rust"][vid], (False, c["strict_reason"]), (vid, c["family"]))
        self.assertGreater(n, 0)

    def test_divergences_are_only_recorded_ones(self):
        """Every vector a legacy arm accepts and the boundary rejects is in the record: the
        boundary rejects nothing the model accepts, and the model's rejections that a legacy arm
        accepts are exactly the record (test_ed25519_strict_legacy.py measures that side)."""
        s = state()
        recorded = {vid for vid, _arm in legacy.recorded_pairs(s["record"])}
        model_accepts = {v["id"] for v in s["doc"]["vectors"] if v["expect"]["accept"]}
        rust_rejects = {vid for vid, (acc, _r) in s["rust"].items() if not acc}
        self.assertEqual(rust_rejects & model_accepts, set())
        self.assertTrue(recorded <= rust_rejects)


if __name__ == "__main__":
    unittest.main(verbosity=2)
