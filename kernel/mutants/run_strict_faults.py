"""Planted faults in the WOVEN-ED25519-STRICT-1 boundary (M3-07), each of which must be caught at
its intended reason: one per byte-level clause (key length, signature length, y range, on the
curve, negative zero, re-encoding, scalar bound, A and R subgroup, A and R identity, equation), the
whole canonicality guard (y range and re-encoding together), the policy-id cache binding and the
policy binding of an admitted key. 15 in all.

What each fault removes. The encoding clauses (y range, on the curve, negative zero, re-encoding)
are one decoder shared by A and R, as in the model's `decode_strict`, so each encoding fault removes
that clause for both points (3 and 7, 4 and 8, 5 and 9, 6 and 10); the direct tests check both
sides. Every other fault removes exactly one clause. Re-encoding alone (6 and 10) cannot change
any verdict or reason through the decoder once the y-range and negative-zero clauses hold
(Argued: decompress returns the x of the requested sign whenever x != 0, and compress reproduces
y < p and that sign), so it is caught only by its direct test, which calls the clause itself; its
corpus run is expected to pass.

    python3 -I kernel/mutants/run_strict_faults.py <repo> <workdir>

The boundary is `kernel/woven-kernel/src/strict/mod.rs`. Each clause's decisive line carries a
`// guard:strict_<clause>` marker. A fault is a list of marker-line replacements (M1's
`apply_mutant`, one line each), a selector of the boundary's direct per-clause unit tests
(`kernel/woven-kernel/src/strict/tests.rs`) and the violation tag those tests print for the
clause's reason (`VIOLATION:strict:<REASON>`, or `VIOLATION:strict_cache:policy_unbound`).

For each fault, and once for the unpatched tree, kernel/ is copied (target/ excluded) to a fresh
directory under <workdir> and the edits are applied to the copy. In the copy:
  1. `cargo test --locked --offline --release -p woven-kernel --lib -- --exact <names>` runs the
     fault's direct tests;
  2. `cargo test --locked --offline --release -p woven-kernel --test strict_corpus` runs the 3028
     corpus vectors (WOVEN_STRICT_CORPUS names the repository's corpus.json), which print
     `VIOLATION:corpus:<expected reason>` for each reason at which a vector disagrees.
The copies share one target directory (as M1's runner does: dependencies build once; each copy's
workspace crates are its own path packages and rebuild).

A fault counts as caught ONLY if the patched copy builds and its direct tests end
`test result: FAILED. 0 passed; N failed; 0 ignored` (exit status 101, N the number of selected
tests), the output carries the fault's tag, and the same selector passes
(`test result: ok. N passed; 0 failed; 0 ignored`) on the unpatched copy. The corpus run is
reported for every fault: `caught at <reason>` when it fails with the fault's `corpus_tag`, or what
it did. The unpatched copy's corpus run must pass. A build failure, an error, a timeout or a missing
tag is NOT caught. The repo's own kernel/ is never touched. Stdlib only. Never run with -O.
"""
import os
import re
import shutil
import subprocess
import sys
import time
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_mutants import copy_kernel  # noqa: E402
from run_witness_faults import cargo_verdict, has_tag, kernel_sources, patch_sources  # noqa: E402

# name, [(marker, replacement line)], (direct unit test names), tag, corpus tag (None: no corpus row)
Fault = namedtuple("Fault", "name edits tests tag corpus_tag")

T = "strict::tests::"

FAULTS = [
    # The brief's ten clauses, then the review's additions (M3-07 review m-1, m-2). The encoding
    # clauses live in one decoder shared by A and R, as in the model (`decode_strict`), so each
    # encoding fault removes the clause for both points; the direct tests check both.
    #
    # Lengths: a key or signature longer than 32 or 64 bytes is truncated (a length-less verifier).
    Fault("key_length",
          [("strict_key_length", "    if key.len() < 32 { return Err(Reason::KeyLength); } // guard:strict_key_length")],
          (T + "key_length_clause",),
          "VIOLATION:strict:KEY_LENGTH", "VIOLATION:corpus:KEY_LENGTH"),
    Fault("sig_length",
          [("strict_sig_length", "    if sig.len() < 64 { return Err(Reason::SigLength); } // guard:strict_sig_length")],
          (T + "sig_length_clause",),
          "VIOLATION:strict:SIG_LENGTH", "VIOLATION:corpus:SIG_LENGTH"),
    # Canonicality, whole: no y < p check and no re-encoding comparison (the permissive decoder).
    Fault("canonicality",
          [("strict_y_range", "    let _ = (enc, side); Ok(()) // guard:strict_y_range"),
           ("strict_reencoding", "    let _ = (point, enc, side); Ok(()) // guard:strict_reencoding")],
          (T + "y_range_clause_for_a_and_r", T + "y_range_is_decided_before_decoding"),
          "VIOLATION:strict:A_Y_OUT_OF_RANGE", "VIOLATION:corpus:A_Y_OUT_OF_RANGE"),
    # The y-range clause alone (re-encoding still rejects, at another reason).
    Fault("y_range",
          [("strict_y_range", "    let _ = (enc, side); Ok(()) // guard:strict_y_range")],
          (T + "y_range_clause_for_a_and_r", T + "y_range_is_decided_before_decoding"),
          "VIOLATION:strict:A_Y_OUT_OF_RANGE", "VIOLATION:corpus:A_Y_OUT_OF_RANGE"),
    # On the curve: a decoder that never fails (an undecodable encoding becomes the identity).
    Fault("on_curve",
          [("strict_on_curve", "    decoded.or(Some(EdwardsPoint::default())).ok_or(side.reasons().1) // guard:strict_on_curve")],
          (T + "not_on_curve_clause", T + "on_curve_clause_alone"),
          "VIOLATION:strict:A_NOT_ON_CURVE", "VIOLATION:corpus:A_NOT_ON_CURVE"),
    Fault("negative_zero",
          [("strict_negative_zero", "    let _ = (enc, side); Ok(()) // guard:strict_negative_zero")],
          (T + "negative_zero_clause_for_a_and_r",),
          "VIOLATION:strict:A_NEGATIVE_ZERO", "VIOLATION:corpus:A_NEGATIVE_ZERO"),
    # Re-encoding alone. Unreachable through the decoder once clauses 3 and 5 hold (Argued:
    # dalek's decompress returns the x of the requested sign whenever x != 0, and compress then
    # reproduces y < p and the sign), so no corpus vector can see it: the direct test calls the
    # clause itself. The corpus run is expected to pass (no row).
    Fault("reencoding",
          [("strict_reencoding", "    let _ = (point, enc, side); Ok(()) // guard:strict_reencoding")],
          (T + "reencoding_clause_alone",),
          "VIOLATION:strict:A_REENCODING_MISMATCH", None),
    Fault("scalar_bound",
          [("strict_s_range", "    let _ = canonical; // guard:strict_s_range")],
          (T + "s_range_clause",),
          "VIOLATION:strict:S_OUT_OF_RANGE", "VIOLATION:corpus:S_OUT_OF_RANGE"),
    Fault("a_subgroup",
          [("strict_a_prime_order", "    let _ = a; // guard:strict_a_prime_order")],
          (T + "a_subgroup_clause", T + "a_subgroup_clause_rejects_a_mixed_order_key_that_verify_strict_accepts"),
          "VIOLATION:strict:A_NOT_PRIME_ORDER", "VIOLATION:corpus:A_NOT_PRIME_ORDER"),
    # Masked at the corpus verdict under the cofactorless equation (strict-policy.md section 9):
    # the direct tests catch it on the clause itself.
    Fault("r_subgroup",
          [("strict_r_prime_order", "    let _ = r; // guard:strict_r_prime_order")],
          (T + "r_subgroup_clause", T + "r_subgroup_clause_is_reported_before_the_equation",
           T + "r_subgroup_clause_sees_what_verify_strict_does_not"),
          "VIOLATION:strict:R_NOT_PRIME_ORDER", "VIOLATION:corpus:R_NOT_PRIME_ORDER"),
    Fault("a_identity",
          [("strict_a_identity", "    let _ = a; // guard:strict_a_identity")],
          (T + "a_identity_clause",),
          "VIOLATION:strict:A_IDENTITY", "VIOLATION:corpus:A_IDENTITY"),
    Fault("r_identity",
          [("strict_r_identity", "    let _ = r; // guard:strict_r_identity")],
          (T + "r_identity_clause",),
          "VIOLATION:strict:R_IDENTITY", "VIOLATION:corpus:R_IDENTITY"),
    Fault("equation",
          [("strict_equation", "    let _ = key.verify_strict(msg, &signature); // guard:strict_equation")],
          (T + "equation_clause",),
          "VIOLATION:strict:EQUATION", "VIOLATION:corpus:EQUATION"),
    # The cache key without the policy identifier: an entry recorded under another policy serves
    # STRICT-1. Not a byte-level clause, so no corpus row.
    Fault("cache_policy_binding",
          [("strict_cache_policy", "    let _ = policy_id; // guard:strict_cache_policy")],
          (T + "cache_key_binds_the_policy_identifier", T + "cache_serves_nothing_recorded_under_another_policy"),
          "VIOLATION:strict_cache:policy_unbound", None),
    # Review M3-07 m-2: a key admitted under another policy is accepted. API-level, no corpus row.
    Fault("key_policy_binding",
          [("strict_key_policy", "    let _ = (policy, key); // guard:strict_key_policy")],
          (T + "verify_rejects_a_key_admitted_under_another_policy",),
          "VIOLATION:strict:POLICY_MISMATCH", None),
]

CORPUS_TESTS = 2   # tests/strict_corpus.rs


def fault(name):
    return next(f for f in FAULTS if f.name == name)


def summary(n):
    return f"{n} of {len(FAULTS)} strict faults caught at their intended reason"


def caught(build_ok, run, tag, baseline, *, ran):
    """True iff the patched copy built, its run failed every selected test (libtest), the output
    has the tag, and the unpatched copy's same selector passed."""
    if not build_ok or run is None or baseline is None:
        return False
    v = cargo_verdict(run.rc, run.output, ran=ran)
    b = cargo_verdict(baseline.rc, baseline.output, ran=ran)
    return v[0] == "failed" and b[0] == "passed" and has_tag(run.output, tag)


_CORPUS_FAILED = re.compile(r"^test result: FAILED\. (\d+) passed; (\d+) failed; 0 ignored; ", re.M)


def corpus_result(run, corpus_tag):
    """What the corpus run did, in words, and whether it caught the fault at its corpus tag. Its two
    tests may fail together or alone (the production-path test accepts any failing clause), so a
    catch is libtest's FAILED summary with at least one failure, exit status 101, and the tag."""
    v = cargo_verdict(run.rc, run.output, ran=CORPUS_TESTS)
    if v[0] == "passed":
        return "passed (no vector disagrees)", False
    m = _CORPUS_FAILED.search(run.output)
    if run.rc != 101 or not m or int(m.group(1)) + int(m.group(2)) != CORPUS_TESTS or int(m.group(2)) == 0:
        return f"errored: {v[1]}", False
    tags = sorted({line.split()[0] for line in run.output.splitlines() if line.startswith("VIOLATION:corpus:")})
    hit = corpus_tag is not None and has_tag(run.output, corpus_tag)
    return f"failed at {', '.join(t.split(':', 2)[2] for t in tags) or '(no tag)'}", hit


# ---- the part that needs cargo -------------------------------------------------------------------

Run = namedtuple("Run", "rc output")


def cargo_test(kdir, target, corpus, args):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), WOVEN_STRICT_CORPUS=str(corpus))
    try:
        r = subprocess.run(["cargo", "test", "--locked", "--offline", "--release", "-p", "woven-kernel", *args],
                           cwd=kdir, env=env, capture_output=True, text=True, check=False, timeout=1800)
    except subprocess.TimeoutExpired as e:
        return Run(None, f"timeout: {e}")
    return Run(r.returncode, r.stdout + r.stderr)


def prepare(repo, work, name, edits):
    kdir = work / name / "kernel"
    if kdir.parent.exists():
        shutil.rmtree(kdir.parent)
    copy_kernel(repo, kdir)
    if edits:
        for rel, text in patch_sources(kernel_sources(kdir), edits).items():
            (kdir / rel).write_text(text, encoding="utf-8")
    return kdir


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    repo, work = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    corpus = repo / "verification" / "ed25519_strict" / "corpus.json"
    target = work / "target"
    t0 = time.time()

    base = prepare(repo, work, "unpatched", None)
    baselines = {}
    for f in FAULTS:
        if f.tests not in baselines:
            baselines[f.tests] = cargo_test(base, target, corpus, ["--lib", "--", "--exact", *f.tests])
    base_corpus = cargo_test(base, target, corpus, ["--test", "strict_corpus"])
    bad = [f.name for f in FAULTS if cargo_verdict(baselines[f.tests].rc, baselines[f.tests].output,
                                                    ran=len(f.tests))[0] != "passed"]
    corpus_ok = cargo_verdict(base_corpus.rc, base_corpus.output, ran=CORPUS_TESTS)[0] == "passed"
    print(f"unpatched copy: direct selectors {len(baselines) - len(bad)} of {len(baselines)} pass; "
          f"corpus {'passes' if corpus_ok else 'FAILS'}")
    if bad or not corpus_ok:
        for name in bad:
            print(f"  {name}: {baselines[fault(name).tests].output[-1500:]}")
        if not corpus_ok:
            print(base_corpus.output[-1500:])
        print("FAIL: the unpatched copy must pass every selector")
        return 1

    n = 0
    for f in FAULTS:
        print(f"\nfault {f.name}")
        for marker, line in f.edits:
            print(f"  guard:{marker} -> {line.strip()}")
        print(f"  intended: {', '.join(t.removeprefix(T) for t in f.tests)}  tag {f.tag}")
        kdir = prepare(repo, work, f.name, f.edits)
        run = cargo_test(kdir, target, corpus, ["--lib", "--", "--exact", *f.tests])
        built = run.rc is not None and "test result:" in run.output
        hit = caught(built, run, f.tag, baselines[f.tests], ran=len(f.tests))
        v = cargo_verdict(run.rc, run.output, ran=len(f.tests))
        print(f"  direct tests: {v[0]} ({v[1]}); tag present: {'yes' if has_tag(run.output, f.tag) else 'no'}")
        if not built:
            print(f"  build or run failed: {run.output[-1200:]}")
        crun = cargo_test(kdir, target, corpus, ["--test", "strict_corpus"])
        words, chit = corpus_result(crun, f.corpus_tag)
        print(f"  corpus: {words}" + (f"; caught at {f.corpus_tag.split(':', 2)[2]}" if chit else
                                       "" if f.corpus_tag is None else "; NOT caught at its corpus tag"))
        print(f"  => {'CAUGHT' if hit else 'NOT CAUGHT'}")
        n += hit
        shutil.rmtree(kdir.parent, ignore_errors=True)
    print(f"\n{summary(n)}")
    print(f"runtime: {time.time() - t0:.0f}s")
    return 0 if n == len(FAULTS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
