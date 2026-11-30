"""Seventeen planted faults in the Rust witness, each of which must be caught by its intended test
at its intended violation (M2.1 Task 4 and its review, and the final review's m1 and m3):
- the nine of spec 8.7 and the spec 5 "Durability" block. `barrier_removed` is on the spec 12.5
  marker `guard:durability_barrier`; `receipt_before_commit` is on the server marker
  `guard:commit_call` (spec 12.5's `guard:sqlite_commit` line has neither the key nor the socket);
- `quarantine_bypass` (spec 12.7, Q2);
- `authorize_check_removed` (final review m1): AuthorizeReceipt's own health check is disabled
  (the line keeps its text, so the lexical marker pin does not see it). Every shipped caller has
  checked health earlier under the same guard, so no wire test can see it either; it is caught
  by the witness's lib unit test `store::tests::authorize_refuses_a_quarantined_guard`,
  `VIOLATION:permit_while_quarantined`;
- the signing race (spec 12.7, Q6; controller ruling 1; review I1 to I3), all tagged with Q6's
  specific reason `VIOLATION:signed_after_quarantine:quarantined_while_paused` (final review m3:
  the store became quarantined while connection A was past its health check and before its
  signature). Q6's other findings carry other tags (`...:other_connection_signed`,
  `VIOLATION:q6_outcome`) and a Q6 setup failure carries none, so none of them is a catch:
  - `released_at_authorize`: AuthorizeReceipt checks health, releases the store's mutex, and
    returns a permit on a leaked decoy mutex (ruling 1's form 1), Q6b;
  - `relocked_without_recheck`: AuthorizeReceipt checks health, releases, passes BQ, re-locks
    the store's mutex and signs with no second check, Q6a;
  - `checked_at_emit`: the committed receipt is signed after its permit is dropped, and health
    is re-checked only before Emit (a form of "sign after drop"), Q6b;
  - `signed_outside_permit`: the receipt path signs after the permit is dropped (ruling 1's
    form 2; the write and replay arms), Q6b;
  - `replay_signed_outside_permit` and `query_signed_outside_permit`: the same on the exact-
    replay arm only, Q6c, and on the QUERY arm, Q6d.
Q6a pauses connection A at BQ, Q6b to Q6d at BS, immediately before the signature, which the
server computes in one function (`signed`), so BS moves with it. A release and re-lock with no
barrier inside the window has no deterministic test (the residual limit, see TestQuarantine).

    python3 -I kernel/mutants/run_witness_faults.py <repo> <workdir>

A fault is a list of `// guard:<marker>` line replacements (M1's `apply_mutant`, one line each),
an intended test and the violation tag that test must report. The intended test is a named test
of the repository's verification/ suites, or (`LIB`) a named lib unit test of woven-witness. For
each fault, and once for the unpatched tree, kernel/ is copied (target/ excluded) to
a fresh directory under <workdir>, the edits are applied to the copy, and the copy is built twice
in its OWN target directories, never shared between copies: the release build
(`cargo build --locked --offline --release`, M1's `build`) and the crash-barriers build
(`... --release -p woven-witness --features crash-barriers`). The only `cargo test` in a copy is a
`LIB` selector, `cargo test --locked --offline -p woven-witness --lib -- --exact <names>` in a
third target directory of the copy's own (the kernel's composition tests, which locate vectors
relative to the repository, never run in a copy). A verification/ selector runs as
`python3 -I -W error::ResourceWarning <repo>/verification/<suite> <names>` from a fresh temp
working directory, with WOVEN_WITNESS_BIN and WOVEN_WITNESS_BARRIER_BIN naming the copy's
binaries.

A fault counts as caught ONLY if: the patched copy builds (both builds); the run ends
`FAILED (failures=N)` with exit status 1 and no `errors=` (or anything else) in that summary; its
output contains the tag; and the same selector passes (`OK`, every named test run) against the
unpatched copy's binaries (run once per selector). For a `LIB` selector the same holds of
libtest's summary: `test result: FAILED. 0 passed; N failed; 0 ignored` with exit status 101,
against `test result: ok. N passed; 0 failed; 0 ignored` on the unpatched copy. A build failure,
an error, a crash, a timeout, a missing tag, or a run that reports a setup failure
(`SETUP FAILURE`) is NOT caught. The repo's own kernel/ and verification/ are never touched.
Faults run one at a time, cargo with 2 jobs (CARGO_BUILD_JOBS). Stdlib only. Never run with -O.
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import namedtuple
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_mutants import MUTANTS, apply_mutant, build, copy_kernel, locate  # noqa: E402

# test_id: (suite file in verification/, (unittest names, Class.test_method,...)), or
#          (LIB, (woven-witness lib unit test paths, module::tests::name,...))
Fault = namedtuple("Fault", "name edits test_id tag")
Run = namedtuple("Run", "rc output")

CRASH, WIRE, INTEROP, ACC = ("test_witness_m2_crash.py", "test_witness_m2_wire.py", "test_witness_m2_interop.py",
                             "test_witness_m2.py")
LIB = "woven-witness --lib"   # a selector of woven-witness's lib unit tests (cargo test in the copy)
_M1 = {m.marker: m.replacement for m in MUTANTS}

# Q6's specific reason for a signing race (final review m3; the crash suite's TestQuarantine.Q6_PAUSED).
Q6_PAUSED = "VIOLATION:signed_after_quarantine:quarantined_while_paused"
# What a run that failed in its setup says (the crash suite's TestQuarantine.Q6_SETUP); never a catch.
SETUP_FAILURE = "SETUP FAILURE"

FAULTS = [
    # The sign and the send move before COMMIT: the server's call of `commit()` (spec 12.5's
    # `guard:sqlite_commit` line has neither the signing key nor the socket).
    Fault("receipt_before_commit",
          [("commit_call",
            "                let permit = { if let Some(line) = receipt(&cfg, pending.watermark().clone()).response_line "
            "{ let _ = s.send_all(&line, SOCKET_TIMEOUT); } let _ = pending.commit(); return }; "
            "// guard:commit_call")],
          (CRASH, ("TestCrashCuts.test_c4",)), "VIOLATION:receipt_without_commit"),
    Fault("pin_unenforced",
          [("pin",
            "    let Some(bound) = sh.pin_to_key.get(&pin).or_else(|| sh.pin_to_key.values().next()) else { let _ = "
            "s.send_all(UNAUTHORIZED_PIN_LINE, SOCKET_TIMEOUT); return }; // guard:pin")],
          (WIRE, ("TestAuthentication.test_a10",)), "VIOLATION:unregistered_pin_bound"),
    Fault("cross_validator",
          [("key_binding", "    let _ = &cfg.bound_key_id; // guard:key_binding")],
          (WIRE, ("TestAuthentication.test_a11",)), "VIOLATION:cross_validator_accepted"),
    Fault("equal_seq_accept",
          [("equal_seq", _M1["equal_seq"])],
          (INTEROP, ("TestConcurrency.test_conflicting_equal_seq_burst",)), "VIOLATION:two_accepted_at_one_seq"),
    Fault("sync_off",
          [("sync_full", 'pub const PRAGMA_SYNC: &str = "PRAGMA synchronous=OFF;"; // guard:sync_full'),
           ("sync_readback", "        let _ = sync; // guard:sync_readback")],
          (CRASH, ("TestSyncAudit.test_sync_audit",)), "VIOLATION:commit_without_fsync"),
    Fault("query_swap",
          [("query_row",
            "    let w = row.cloned().map(|mut w| { std::mem::swap(&mut w.max_round, &mut w.lock_round); w })"
            ".unwrap_or_else(nothing_recorded); // guard:query_row")],
          (ACC, ("TestAcceptance.test_acc_python_client_rust_witness",)), "VIOLATION:query_mismatch"),
    Fault("lost_serialization",
          [("serialize",
            "        let fresh: &'static Mutex<Guarded> = Box::leak(Box::new(Mutex::new(Guarded { conn: { let c = "
            "Connection::open(sqlite_path(&self.path)).expect(\"a second connection\"); let _ = "
            "c.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS)); c }, health: Health::Healthy, marker: "
            "marker_path(&self.path) }))); let mut tx = Tx { g: "
            "fresh.lock().unwrap_or_else(PoisonError::into_inner), armed: true }; let early = read_row(&tx, kid); "
            "// guard:serialize"),
           ("read_in_tx",
            "        let prior = match early { Ok(p) => p, Err(()) => { let a = fail(&tx); return done(tx, a) } }; "
            "// guard:read_in_tx")],
          (INTEROP, ("TestInterleaving.test_interleaving_paused_at_B2",)), "VIOLATION:lost_serialization"),
    Fault("extra_downgrade",
          [("sync_full", 'pub const PRAGMA_SYNC: &str = "PRAGMA synchronous=FULL;"; // guard:sync_full'),
           ("sync_readback", '        if sync != 2 { return Err(OpenError::Pragma("synchronous")); } // guard:sync_readback')],
          (CRASH, ("TestSyncAudit.test_sync_audit",)), "VIOLATION:directory_sync_missing"),
    Fault("barrier_removed",
          [("durability_barrier", "    let _ = dir; Ok(()) // guard:durability_barrier")],
          (CRASH, ("TestSyncAudit.test_sync_audit", "TestDurability.test_s7")),
          "VIOLATION:receipt_without_durability_barrier"),
    # Spec 12.7: AuthorizeReceipt re-runs the barrier on a quarantined store and treats success
    # as Healthy. The early silences (before BEGIN, before QUERY's read) go too, or they would
    # hide it.
    Fault("quarantine_bypass",
          [("authorize_receipt",
            "        if tx.g.health != Health::Healthy { if sync_dir(&self.dir).is_err() { return None; } "
            "tx.g.health = Health::Healthy; } // guard:authorize_receipt"),
           ("quarantine_before_begin", "        let _ = tx.g.health; // guard:quarantine_before_begin"),
           ("quarantine_before_read", "        let _ = tx.g.health; // guard:quarantine_before_read")],
          (CRASH, ("TestQuarantine.test_q2_later_sync_succeeds",)), "VIOLATION:quarantine_bypass"),
    # Controller ruling 1, form 1 (review I1): AuthorizeReceipt checks health, releases the store's
    # mutex, and returns a permit on a leaked decoy mutex (the lost_serialization technique).
    Fault("released_at_authorize",
          [("authorize_receipt",
            "        if tx.g.health != Health::Healthy { return None; } drop(tx); let decoy: &'static Mutex<Guarded> = "
            "Box::leak(Box::new(Mutex::new(Guarded { conn: Connection::open_in_memory().expect(\"decoy\"), health: "
            "Health::Healthy, marker: PathBuf::new() }))); hit(\"BQ\"); return Some(SigningPermit { held: Tx { g: "
            "decoy.lock().unwrap_or_else(PoisonError::into_inner), armed: false }, row }); // guard:authorize_receipt")],
          (CRASH, ("TestQuarantine.test_q6b_concurrent_at_sign",)), Q6_PAUSED),
    # Review I2: release, BQ inside the window, re-lock the store's mutex, no second health check.
    Fault("relocked_without_recheck",
          [("authorize_receipt",
            "        if tx.g.health != Health::Healthy { return None; } drop(tx); hit(\"BQ\"); return Some(SigningPermit "
            "{ held: Tx { g: self.lock(), armed: false }, row }); // guard:authorize_receipt")],
          (CRASH, ("TestQuarantine.test_q6a_concurrent_at_authorize",)), Q6_PAUSED),
    # A form of "sign after drop" (was signed_after_quarantine in 8bf39b8): the committed
    # receipt's permit is released as soon as AuthorizeReceipt gives it, the receipt is signed
    # without it, and the mutex is re-locked (`Store::health`) to check health only before Emit.
    # No receipt is sent after quarantine, but a signature is computed after it.
    Fault("checked_at_emit",
          [("sign_committed",
            "                let line = { let w = permit.row().cloned(); drop(permit); let line = w.and_then(|w| "
            "signed(|| receipt(&cfg, w))); line.filter(|_| sh.store.health() == crate::store::Health::Healthy) }; "
            "// guard:sign_committed")],
          (CRASH, ("TestQuarantine.test_q6b_concurrent_at_sign",)), Q6_PAUSED),
    # Controller ruling 1, form 2: the signature is computed after the permit is dropped (the
    # receipt path, shared by the write and replay arms).
    Fault("signed_outside_permit",
          [("sign_receipt", "    drop(permit); signed(|| receipt(cfg, w)) // guard:sign_receipt")],
          (CRASH, ("TestQuarantine.test_q6b_concurrent_at_sign",)), Q6_PAUSED),
    # Review I3: the same on the exact-replay arm only, and on the QUERY arm.
    Fault("replay_signed_outside_permit",
          [("sign_replay",
            "            Decided::Replay(permit) => { let w = permit.row().cloned(); drop(permit); "
            "w.and_then(|w| signed(|| receipt(&cfg, w))) } // guard:sign_replay")],
          (CRASH, ("TestQuarantine.test_q6c_replay_concurrent_at_sign",)), Q6_PAUSED),
    Fault("query_signed_outside_permit",
          [("sign_query",
            "    let row = permit.row().cloned(); drop(permit); signed(|| query_receipt(cfg, row.as_ref())) "
            "// guard:sign_query")],
          (CRASH, ("TestQuarantine.test_q6d_query_concurrent_at_sign",)), Q6_PAUSED),
    # Final review m1: AuthorizeReceipt's own health check never refuses. The line keeps the text
    # `Health::Healthy` (the lexical pin `durability_markers_are_unique_and_pinned` passes), and no
    # wire test reaches the check (every caller checked health earlier under the same guard). The
    # lib unit test quarantines the held guard after those early checks.
    Fault("authorize_check_removed",
          [("authorize_receipt",
            "        if tx.g.health != Health::Healthy && false { return None; } // guard:authorize_receipt")],
          (LIB, ("store::tests::authorize_refuses_a_quarantined_guard",)), "VIOLATION:permit_while_quarantined"),
]

RUN_TIMEOUT_S = 5400
JOBS = "2"


def fault(name):
    return next(f for f in FAULTS if f.name == name)


def kernel_sources(kdir):
    """{path relative to kdir: text} of every .rs file, target/ excluded."""
    kdir = Path(kdir)
    return {str(p.relative_to(kdir)): p.read_text(encoding="utf-8") for p in sorted(kdir.rglob("*.rs"))
            if p.relative_to(kdir).parts[0] != "target"}


def patch_sources(files, edits):
    """{path: patched text} of the files the edits change; `files` is not modified. Each marker
    must be located exactly once over all files (MarkerError otherwise)."""
    out = {}
    for marker, replacement in edits:
        path = locate(files, marker)
        out[path] = apply_mutant(out.get(path, files[path]), marker, replacement)
    return out


_SUMMARY = re.compile(r"^(OK|FAILED)(?: \((.*)\))?$")
_RAN = re.compile(r"^Ran (\d+) tests? in ")


def verdict(rc, output, ran=None):
    """("passed", n tests), ("failed", n failures) or ("errored", why), from a unittest run's exit
    status and output: the last summary line after the last `Ran N tests` line. Passed is exactly
    `OK` with exit status 0; failed is exactly `FAILED (failures=N)` with exit status 1. With
    `ran`, exactly that many tests must have run."""
    lines = output.splitlines()
    idx = [i for i, line in enumerate(lines) if _RAN.match(line)]
    if rc is None:
        return "errored", "timeout"
    if not idx:
        return "errored", f"no unittest summary (exit status {rc})"
    n_ran = int(_RAN.match(lines[idx[-1]]).group(1))
    if ran is not None and n_ran != ran:
        return "errored", f"ran {n_ran} tests, not {ran}"
    summ = [m for m in (_SUMMARY.match(line) for line in lines[idx[-1] + 1:]) if m]
    if not summ:
        return "errored", f"no OK/FAILED line (exit status {rc})"
    m = summ[-1]
    if m.group(1) == "OK" and m.group(2) is None and rc == 0:
        return "passed", n_ran
    f = re.fullmatch(r"failures=(\d+)", m.group(2) or "")
    if m.group(1) == "FAILED" and f and rc == 1:
        return "failed", int(f.group(1))
    return "errored", f"{m.group(0)} (exit status {rc})"


_CARGO_RUNNING = re.compile(r"^running (\d+) tests?$")
_CARGO_RESULT = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
                           r"(\d+) measured; (\d+) filtered out")


def cargo_verdict(rc, output, ran=None):
    """`verdict` for a `LIB` selector, from libtest's output (one test binary: the lib). Passed is
    exactly `test result: ok.` with every test run passing, none ignored, and exit status 0;
    failed is `test result: FAILED.` with none passed or ignored and exit status 101 (libtest's
    failure status). A build failure prints no `test result` line, so it is errored."""
    if rc is None:
        return "errored", "timeout"
    lines = output.splitlines()
    running = [int(m.group(1)) for m in (_CARGO_RUNNING.match(line) for line in lines) if m]
    results = [m for m in (_CARGO_RESULT.match(line) for line in lines) if m]
    if len(running) != 1 or len(results) != 1:
        return "errored", f"not one libtest run ({len(running)} running, {len(results)} results; exit status {rc})"
    n_ran = running[0]
    if ran is not None and n_ran != ran:
        return "errored", f"ran {n_ran} tests, not {ran}"
    word, passed, failed, ignored = results[0].group(1), *(int(results[0].group(i)) for i in (2, 3, 4))
    if word == "ok" and rc == 0 and (passed, failed, ignored) == (n_ran, 0, 0):
        return "passed", n_ran
    if word == "FAILED" and rc == 101 and (passed, failed, ignored) == (0, n_ran, 0):
        return "failed", failed
    return "errored", f"{results[0].group(0)} (exit status {rc})"


def judge(test_id):
    """The verdict function of a selector: libtest's for `LIB`, unittest's otherwise."""
    return cargo_verdict if test_id[0] == LIB else verdict


def has_tag(output, tag):
    """The tag occurs, not followed by another identifier character."""
    return re.search(re.escape(tag) + r"(?![A-Za-z0-9_])", output) is not None


def caught(build_ok, run, tag, baseline, *, ran, judge=verdict):
    """(caught?, why). `run` and `baseline` are Runs of the same selector on the patched and the
    unpatched copy (None if not run). `ran` is the number of tests the selector names (required):
    each of the two runs must have run exactly that many. `judge` reads a run (`verdict`, or
    `cargo_verdict` for a `LIB` selector). A run that reports a setup failure is not a catch,
    whatever else it reports (final review m3)."""
    if not build_ok:
        return False, "the patched copy does not build"
    if baseline is None or judge(baseline.rc, baseline.output, ran=ran)[0] != "passed":
        return False, "the selector does not pass on the unpatched tree"
    if run is None:
        return False, "not run"
    v, n = judge(run.rc, run.output, ran=ran)
    if v != "failed":
        return False, f"the run did not end in failures only: {v} ({n})"
    if SETUP_FAILURE in run.output:
        return False, "the run reports a setup or infrastructure failure"
    if not has_tag(run.output, tag):
        return False, f"the run failed without {tag}"
    return True, "caught"


# ---- the part that needs cargo, strace and the pinned reference ---------------------------

def build_barriers(kdir, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    r = subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "-p", "woven-witness",
                        "--features", "crash-barriers"], cwd=kdir, env=env, capture_output=True, text=True, check=False)
    return r.returncode == 0, (r.stdout + r.stderr)[-2000:]


def prepare(repo, work, name, edits):
    """Copy, patch and build one copy: (binaries {release, barrier} or None, log)."""
    root = work / name
    if root.exists():
        shutil.rmtree(root)
    kdir = root / "kernel"
    copy_kernel(repo, kdir)
    if edits:
        for path, text in patch_sources(kernel_sources(kdir), edits).items():
            (kdir / path).write_text(text, encoding="utf-8")
    t0 = time.time()
    ok, log = build(kdir, root / "target")
    if not ok:
        return None, f"release build failed:\n{log}"
    ok, log2 = build_barriers(kdir, root / "target-barriers")
    if not ok:
        return None, f"barrier build failed:\n{log2}"
    bins = {"release": root / "target" / "release" / "woven-witness",
            "barrier": root / "target-barriers" / "release" / "woven-witness"}
    if not all(p.is_file() for p in bins.values()):
        return None, f"a binary is missing: {bins}"
    bins["kernel"], bins["target-test"] = kdir, root / "target-test"   # for a LIB selector
    return bins, f"built in {time.time() - t0:.0f}s"


def selector_command(repo, work, label, test_id, bins):
    """(argv, cwd, env) of the intended test on `bins`: a verification/ suite from a fresh temp
    working directory, or a `LIB` selector's `cargo test` in the copy, in its own target dir."""
    suite, names = test_id
    if suite == LIB:
        env = dict(os.environ, CARGO_TARGET_DIR=str(bins["target-test"]))
        argv = ["cargo", "test", "--locked", "--offline", "-p", "woven-witness", "--lib", "--", "--exact", *names]
        return argv, bins["kernel"], env
    cwd = Path(tempfile.mkdtemp(prefix=f"run-{label}-", dir=work))
    env = dict(os.environ, WOVEN_WITNESS_BIN=str(bins["release"]), WOVEN_WITNESS_BARRIER_BIN=str(bins["barrier"]))
    return [sys.executable, "-I", "-W", "error::ResourceWarning", str(repo / "verification" / suite), *names], cwd, env


def run_selector(repo, work, label, test_id, bins):
    """The intended test on `bins` (`selector_command`)."""
    names = test_id[1]
    cmd, cwd, env = selector_command(repo, work, label, test_id, bins)
    t0 = time.time()
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        out, _ = p.communicate(timeout=RUN_TIMEOUT_S)
        rc = p.returncode
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        rc = None
    text = out.decode("utf-8", "replace")
    (work / f"{label}.out").write_text(text, encoding="utf-8")
    print(f"  {label}: {' '.join(names)} -> {judge(test_id)(rc, text, ran=len(names))} in {time.time() - t0:.0f}s"
          f" (output: {work / (label + '.out')})", flush=True)
    return Run(rc, text)


def _drop_targets(work, name):
    for t in ("target", "target-barriers", "target-test"):
        shutil.rmtree(work / name / t, ignore_errors=True)


def _tag_lines(output, tag, limit=2):
    return [line.strip()[:240] for line in output.splitlines() if has_tag(line, tag)][:limit]


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    repo, work = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.environ["CARGO_BUILD_JOBS"] = JOBS
    t0 = time.time()

    print("unpatched copy", flush=True)
    bins, log = prepare(repo, work, "unpatched", None)
    if bins is None:
        print(f"unpatched copy: {log}")
        return 1
    print(f"  {log}", flush=True)
    baseline = {}
    for f in FAULTS:
        if f.test_id not in baseline:
            run = run_selector(repo, work, f"unpatched-{len(baseline)}", f.test_id, bins)
            ok = judge(f.test_id)(run.rc, run.output, ran=len(f.test_id[1]))[0] == "passed"
            baseline[f.test_id] = run if ok else None
            if not ok:
                print(f"  the unpatched tree does not pass {f.test_id}")
    _drop_targets(work, "unpatched")

    n, rows = 0, []
    for f in FAULTS:
        print(f"\nfault {f.name}", flush=True)
        for marker, replacement in f.edits:
            print(f"  guard:{marker} -> {replacement.strip()}")
        print(f"  intended: {f.test_id[0]} {' '.join(f.test_id[1])}, tag {f.tag}")
        bins, log = prepare(repo, work, f.name, f.edits)
        print(f"  {log.splitlines()[0] if bins else log}", flush=True)
        run = run_selector(repo, work, f.name, f.test_id, bins) if bins else None
        hit, why = caught(bins is not None, run, f.tag, baseline.get(f.test_id), ran=len(f.test_id[1]),
                          judge=judge(f.test_id))
        if run is not None:
            for line in _tag_lines(run.output, f.tag):
                print(f"    {line}")
        print(f"  => {'CAUGHT' if hit else 'NOT CAUGHT'} ({why})", flush=True)
        b = baseline.get(f.test_id)
        rows.append((f.name, judge(f.test_id)(b.rc, b.output) if b else "did not pass",
                     judge(f.test_id)(run.rc, run.output) if run else ("build failed", None), hit))
        n += hit
        _drop_targets(work, f.name)

    print("\nfault | unpatched | patched | caught")
    for name, b, p, hit in rows:
        print(f"{name} | {b} | {p} | {'yes' if hit else 'no'}")
    print(f"\n{n} of {len(FAULTS)} caught")
    print(f"runtime: {time.time() - t0:.0f}s")
    return 0 if n == len(FAULTS) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
