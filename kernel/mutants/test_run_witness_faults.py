"""Fast self-check of run_witness_faults.py's own logic (no cargo, no witness). Stdlib unittest.

Run from a temp dir:  python3 -I kernel/mutants/test_run_witness_faults.py
"""
import importlib.util
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_mutants as rm  # noqa: E402
import run_witness_faults as wf  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def _sources():
    return wf.kernel_sources(REPO / "kernel")


def _marker_lines(text, marker):
    return [i for i, line in enumerate(text.split("\n")) if line.rstrip().endswith("// guard:" + marker)]


def _crash_suite():
    path = REPO / "verification" / wf.CRASH
    spec = importlib.util.spec_from_file_location("_wf_crash_suite", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _lib_test_source(name):
    """(source file, test function name) of a `LIB` selector `module::tests::name`."""
    module, *_, fn = name.split("::")
    return REPO / "kernel" / "woven-witness" / "src" / f"{module}.rs", fn


# ---- final review m2: no socket write while a SigningPermit is live (server.rs, lexical) ----

_SEND = re.compile(r"(?<![A-Za-z0-9_])(send_all|send_receipt|send_unsigned)\(")
_MOVE = re.compile(r"(?<![A-Za-z0-9_])sign_(receipt|query)\(&?cfg, permit\)")
_FN = re.compile(r"(?<![A-Za-z0-9_])fn ([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\(")


def _code(src):
    """server.rs without comments and string contents (a string's quotes stay)."""
    out = []
    for line in src.splitlines():
        line = re.sub(r'"(?:[^"\\]|\\.)*"', '""', line)
        out.append(line.split("//")[0])
    return "\n".join(out)


def _close(code, i, open_ch, close_ch):
    """The index just past the bracket matching the one at `code[i]`."""
    depth = 0
    for j in range(i, len(code)):
        if code[j] == open_ch:
            depth += 1
        elif code[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j + 1
    raise ValueError("unbalanced")


def _functions(code):
    """[(name, parameter text, body text)] of every `fn` with a body."""
    out = []
    for m in _FN.finditer(code):
        params_end = _close(code, m.end() - 1, "(", ")")
        brace = code.find("{", params_end)
        semi = code.find(";", params_end)
        if brace < 0 or (0 <= semi < brace):
            continue   # a declaration without a body
        out.append((m.group(1), code[m.end():params_end - 1], code[brace:_close(code, brace, "{", "}")]))
    return out


def _statement_end(body, i):
    """The index just past the `;` that ends the statement starting at `body[i]`."""
    depth = 0
    for j in range(i, len(body)):
        c = body[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == ";" and depth == 0:
            return j + 1
    raise ValueError("no end of statement")


def permit_problems(src):
    """Final review m2: the permit is dropped before Emit, by the server's structure (the type
    does not enforce it: `SigningPermit::sign` borrows the permit). A lexical check of server.rs:
    - every function that takes a SigningPermit takes it by value (so it is dropped when that
      function returns) and writes nothing to the socket;
    - in every other function, each permit binding (`let permit =`, `let Some(permit) =`, or a
      match arm's `(permit) =>`) is moved into `sign_receipt(&cfg, permit)` or
      `sign_query(&cfg, permit)` with no `send_all`, `send_receipt` or `send_unsigned` between
      the binding and that move;
    - `SigningPermit` is named nowhere else but the `use` line.
    Returns the problems found ([] if none)."""
    code = _code(src)
    problems = []
    fns = _functions(code)
    named = len(re.findall(r"(?<![A-Za-z0-9_])SigningPermit(?![A-Za-z0-9_])", code))
    takers = [(n, ps, b) for n, ps, b in fns if "SigningPermit" in ps]
    uses = len(re.findall(r"use crate::store::\{[^}]*(?<![A-Za-z0-9_])SigningPermit(?![A-Za-z0-9_])", code))
    if named != uses + len(takers):
        problems.append(f"SigningPermit is named {named} times, not only in the use line and {len(takers)} parameters")
    for name, params, body in takers:
        if not re.search(r"(?<![A-Za-z0-9_&])permit: SigningPermit<", params):
            problems.append(f"{name} does not take its SigningPermit by value: ({params.strip()})")
        if _SEND.search(body):
            problems.append(f"{name} takes a SigningPermit and writes to the socket")
    for name, params, body in fns:
        if "SigningPermit" in params:
            continue
        lets = [(m.start(), _statement_end(body, m.start()))
                for m in re.finditer(r"(?<![A-Za-z0-9_])let (?:Some\()?permit(?![A-Za-z0-9_])", body)]
        starts = [end for _, end in lets]
        for m in re.finditer(r"\(permit\)\s*=>", body):
            if not any(a <= m.start() < b for a, b in lets):
                starts.append(m.end())
        for start in sorted(starts):
            mv = _MOVE.search(body, start)
            if mv is None:
                problems.append(f"{name}: a permit bound at offset {start} is not moved into sign_receipt or sign_query")
                continue
            send = _SEND.search(body, start, mv.start())
            if send:
                problems.append(f"{name}: {send.group(1)} while a permit is live (offset {send.start()})")
    return problems


class TheFaults(unittest.TestCase):
    # M2.1 Task 4: the 9 of spec 8.7 (the durability ones on the spec 12.5 markers),
    # quarantine_bypass (spec 12.7), and the signing race (controller ruling 1 and the Task 4
    # review, I1 to I3): released at AuthorizeReceipt (decoy permit), re-locked without a re-check
    # (window spanning BQ), checked at Emit, signed outside the permit on the shared receipt
    # path, on the replay arm only and on the QUERY arm: 16. The final review's m1 adds
    # authorize_check_removed (AuthorizeReceipt's own check disabled): 17.
    NAMES = ["receipt_before_commit", "pin_unenforced", "cross_validator", "equal_seq_accept", "sync_off",
             "query_swap", "lost_serialization", "extra_downgrade", "barrier_removed", "quarantine_bypass",
             "released_at_authorize", "relocked_without_recheck", "checked_at_emit", "signed_outside_permit",
             "replay_signed_outside_permit", "query_signed_outside_permit", "authorize_check_removed"]
    SIGNING = NAMES[10:16]

    def test_seventeen_faults_with_distinct_names(self):
        self.assertEqual([f.name for f in wf.FAULTS], self.NAMES)
        for f in wf.FAULTS:
            self.assertTrue(f.tag.startswith("VIOLATION:"), f.name)
            self.assertTrue(f.edits, f.name)
            self.assertEqual(len({m for m, _ in f.edits}), len(f.edits), f"{f.name}: a marker edited twice")

    def test_tags_are_distinct_but_for_the_signing_race(self):
        by_tag = {}
        for f in wf.FAULTS:
            by_tag.setdefault(f.tag, []).append(f.name)
        shared = {t: n for t, n in by_tag.items() if len(n) > 1}
        self.assertEqual(shared, {wf.Q6_PAUSED: self.SIGNING})
        self.assertEqual(len(by_tag), 12)

    def test_the_signing_faults_need_q6s_specific_reason(self):
        """Final review m3: each signing fault is caught only by Q6's race finding (A paused past
        its health check when the store quarantined), not by Q6's generic prefix, its other
        findings, or its setup failures; the runner's names are the crash suite's."""
        q = _crash_suite().TestQuarantine
        self.assertEqual(wf.Q6_PAUSED, q.Q6_PAUSED)
        self.assertIn(wf.SETUP_FAILURE, q.Q6_SETUP)
        self.assertNotIn("VIOLATION", q.Q6_SETUP)
        others = (q.Q6_OTHERS, q.Q6_OUTCOME, "VIOLATION:signed_after_quarantine")
        self.assertEqual(len({q.Q6_PAUSED, *others}), 4)
        for other in others:
            with self.subTest(other=other):
                self.assertFalse(wf.has_tag(f"AssertionError: {other}: B's reply: ...", wf.Q6_PAUSED))
        for name in self.SIGNING:
            with self.subTest(fault=name):
                self.assertEqual(wf.fault(name).tag, wf.Q6_PAUSED)

    def test_q6_classifies_a_race_a_setup_failure_and_another_signer(self):
        """Q6's classifier (`TestQuarantine.q6_findings`) on results shaped like the runs: a
        signing fault lets B run, quarantine and end while A is paused, so B's client is gone
        before the later wait for its B0 hit (`b_conn` None, as in the planted-fault run on
        0237b2d): that is the race, not a setup failure. A missing injection, or a B with no
        barrier hit at all, is a setup failure and carries no VIOLATION tag."""
        mod = _crash_suite()
        q, cuts = mod.TestQuarantine, mod.cuts

        def result(**kw):
            r = cuts.Q6Result()
            r.injected_ok, r.a_conn = True, "2"
            for k, v in kw.items():
                setattr(r, k, v)
            return r

        def text(r):
            setup, found = q.q6_findings(r, "BS", cuts.STATE_NEW, "a fresh ADVANCE")
            return (f"{q.Q6_SETUP}: " + "; ".join(setup)) if setup else " | ".join(found)

        race = text(result(b_hits_while_paused=["3.B0.hit"], line_while_paused=True, b_conn=None))
        self.assertTrue(wf.has_tag(race, wf.Q6_PAUSED), race)
        self.assertNotIn(wf.SETUP_FAILURE, race)
        self.assertIn("signature computed after quarantine", race)
        for setup in (result(injected_ok=False, injected_at="nothing injected"), result(b_conn=None)):
            out = text(setup)
            with self.subTest(setup=out):
                self.assertIn(wf.SETUP_FAILURE, out)
                self.assertNotIn("VIOLATION", out)
        other = text(result(b_conn="3", others_signing=["4.BS.hit"]))
        self.assertTrue(wf.has_tag(other, q.Q6_OTHERS), other)
        self.assertFalse(wf.has_tag(other, wf.Q6_PAUSED), other)

    def test_the_spec_12_markers_anchor_the_faults(self):
        markers = {f.name: [m for m, _ in f.edits] for f in wf.FAULTS}
        self.assertEqual(markers["receipt_before_commit"], ["commit_call"])
        self.assertEqual(markers["barrier_removed"], ["durability_barrier"])
        self.assertEqual(markers["quarantine_bypass"],
                         ["authorize_receipt", "quarantine_before_begin", "quarantine_before_read"])
        # ruling 1's form 1 and the review's I2 class are both at AuthorizeReceipt itself
        self.assertEqual(markers["released_at_authorize"], ["authorize_receipt"])
        self.assertEqual(markers["relocked_without_recheck"], ["authorize_receipt"])
        self.assertEqual(markers["checked_at_emit"], ["sign_committed"])
        self.assertEqual(markers["signed_outside_permit"], ["sign_receipt"])
        self.assertEqual(markers["replay_signed_outside_permit"], ["sign_replay"])
        self.assertEqual(markers["query_signed_outside_permit"], ["sign_query"])
        self.assertEqual(markers["authorize_check_removed"], ["authorize_receipt"])
        self.assertFalse(any("commit_then_sign" in m for ms in markers.values() for m in ms), "retired (spec 12.5)")

    def test_the_new_faults_are_caught_where_spec_12_says(self):
        def q(name):
            return (wf.CRASH, (f"TestQuarantine.{name}",))
        self.assertEqual((wf.fault("quarantine_bypass").test_id, wf.fault("quarantine_bypass").tag),
                         (q("test_q2_later_sync_succeeds"), "VIOLATION:quarantine_bypass"))
        want = {"released_at_authorize": "test_q6b_concurrent_at_sign",
                "relocked_without_recheck": "test_q6a_concurrent_at_authorize",
                "checked_at_emit": "test_q6b_concurrent_at_sign",
                "signed_outside_permit": "test_q6b_concurrent_at_sign",
                "replay_signed_outside_permit": "test_q6c_replay_concurrent_at_sign",
                "query_signed_outside_permit": "test_q6d_query_concurrent_at_sign"}
        for name, test in want.items():
            with self.subTest(fault=name):
                self.assertEqual((wf.fault(name).test_id, wf.fault(name).tag), (q(test), wf.Q6_PAUSED))
        self.assertEqual(wf.fault("receipt_before_commit").test_id, (wf.CRASH, ("TestCrashCuts.test_c4",)))
        self.assertEqual((wf.fault("authorize_check_removed").test_id, wf.fault("authorize_check_removed").tag),
                         ((wf.LIB, ("store::tests::authorize_refuses_a_quarantined_guard",)),
                          "VIOLATION:permit_while_quarantined"))

    def test_authorize_check_removed_keeps_the_text_the_lexical_pin_sees(self):
        """Final review m1: the fault leaves `Health::Healthy` on the line (the marker pin
        `durability_markers_are_unique_and_pinned` is lexical), and only disables the refusal."""
        (marker, rep_), = wf.fault("authorize_check_removed").edits
        path = rm.locate(_sources(), marker)
        line = _sources()[path].split("\n")[_marker_lines(_sources()[path], marker)[0]]
        self.assertIn("Health::Healthy", rep_)
        self.assertEqual(rep_.replace(" && false", ""), line)

    def test_the_store_side_forms(self):
        """released_at_authorize releases the store's mutex and returns a permit on a leaked
        decoy mutex (the lost_serialization technique); relocked_without_recheck releases, hits
        BQ inside the window, and re-locks the store's mutex with no second health check."""
        (_, dec), = wf.fault("released_at_authorize").edits
        self.assertIn("drop(tx)", dec)
        self.assertIn("Box::leak", dec)
        self.assertNotIn("self.lock()", dec)
        (_, rel), = wf.fault("relocked_without_recheck").edits
        self.assertLess(rel.index("drop(tx)"), rel.index('hit("BQ")'))
        self.assertLess(rel.index('hit("BQ")'), rel.index("self.lock()"))
        self.assertEqual(rel.count("Health::Healthy"), 1, "one health check, before the release")

    def test_the_server_side_forms_sign_through_bs(self):
        """Every server-side form still computes the signature with the server's `signed`, the
        function that hits BS, so Q6 pauses A at its signature wherever the fault puts it; and
        none keeps the signature inside `SigningPermit::sign`."""
        for name in ("checked_at_emit", "signed_outside_permit", "replay_signed_outside_permit",
                     "query_signed_outside_permit"):
            for _, replacement in wf.fault(name).edits:
                with self.subTest(fault=name):
                    self.assertIn("signed(||", replacement)
                    self.assertNotIn(".sign(", replacement)
                    self.assertIn("drop(permit)", replacement)

    def test_no_send_while_a_permit_is_live(self):
        """Final review m2: in server.rs, nothing is written to the socket while a SigningPermit
        (the store's mutex) is live; `permit_problems` says how this is read."""
        src = (REPO / "kernel" / "woven-witness" / "src" / "server.rs").read_text(encoding="utf-8")
        self.assertEqual(permit_problems(src), [])
        code = _code(src)
        self.assertEqual(len(_MOVE.findall(code)), 3, "the committed, replay and QUERY arms")
        self.assertEqual({n for n, ps, _ in _functions(code) if "SigningPermit" in ps}, {"sign_receipt", "sign_query"})

    def test_the_permit_check_fires(self):
        """Negative controls of `permit_problems` on edited copies of server.rs."""
        src = (REPO / "kernel" / "woven-witness" / "src" / "server.rs").read_text(encoding="utf-8")
        committed = "                let line = sign_receipt(&cfg, permit); // guard:sign_committed"
        receipt_fn = "fn sign_receipt(cfg: &WitnessConfig, permit: SigningPermit<'_>) -> Option<Vec<u8>> {"
        query_arm = "            sign_query(&cfg, permit)\n"
        for marker in (committed, receipt_fn, query_arm):
            self.assertEqual(src.count(marker), 1, marker)
        controls = {
            "a send before the move": src.replace(committed, "                let _ = s.send_all(b\"x\", SOCKET_TIMEOUT);\n" + committed),
            "a borrowed permit": src.replace(receipt_fn, receipt_fn.replace("permit: SigningPermit", "permit: &SigningPermit")),
            "a send inside a permit-taking function": src.replace(
                receipt_fn, "fn sign_receipt(cfg: &WitnessConfig, permit: SigningPermit<'_>, s: &mut RecordStream) "
                "-> Option<Vec<u8>> {\n    let _ = s.send_all(b\"x\", SOCKET_TIMEOUT);"),
            "a permit dropped, not moved": src.replace(query_arm, "            { drop(permit); None }\n"),
            "a permit kept in a struct": src + "\nstruct Kept<'a> { p: SigningPermit<'a> }\n",
        }
        for what, edited in controls.items():
            with self.subTest(control=what):
                self.assertNotEqual(permit_problems(edited), [], what)

    def test_every_signed_line_in_the_server_goes_through_bs(self):
        """Review m3: every `receipt(` and `query_receipt(` call in server.rs (outside comments) is
        made inside `signed(|| ...)`, so BS is hit before every signature the server computes."""
        src = (REPO / "kernel" / "woven-witness" / "src" / "server.rs").read_text(encoding="utf-8")
        calls = 0
        for line in src.splitlines():
            code = line.split("//")[0]
            for m in __import__("re").finditer(r"(?<![A-Za-z_])(query_receipt|receipt)\(", code):
                calls += 1
                self.assertTrue(code[:m.start()].rstrip().endswith("signed(||"), line)
        self.assertGreaterEqual(calls, 2)   # the QUERY answer and the receipt (the import list has no call)

    def test_each_marker_is_located_exactly_once(self):
        files = _sources()
        for f in wf.FAULTS:
            for marker, _ in f.edits:
                with self.subTest(fault=f.name, marker=marker):
                    path = rm.locate(files, marker)
                    self.assertEqual(len(_marker_lines(files[path], marker)), 1)

    def test_each_patch_changes_exactly_its_marker_lines(self):
        files = _sources()
        for f in wf.FAULTS:
            with self.subTest(fault=f.name):
                patched = wf.patch_sources(files, f.edits)
                want = {}
                for marker, replacement in f.edits:
                    path = rm.locate(files, marker)
                    want.setdefault(path, {})[_marker_lines(files[path], marker)[0]] = replacement
                self.assertEqual(set(patched), set(want), "patched files")
                for path, new in patched.items():
                    old_lines, new_lines = files[path].split("\n"), new.split("\n")
                    self.assertEqual(len(old_lines), len(new_lines), path)
                    changed = {i: b for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b}
                    self.assertEqual(changed, want[path], path)

    def test_equal_seq_is_m1s_replacement(self):
        m1 = {m.marker: m.replacement for m in rm.MUTANTS}
        f = wf.fault("equal_seq_accept")
        self.assertEqual(f.edits, [("equal_seq", m1["equal_seq"])])

    def test_no_fault_edits_an_m1_marker_but_equal_seq(self):
        m1 = {m.marker for m in rm.MUTANTS}
        for f in wf.FAULTS:
            for marker, _ in f.edits:
                if marker in m1:
                    self.assertEqual((f.name, marker), ("equal_seq_accept", "equal_seq"))

    def test_patching_leaves_the_input_unchanged(self):
        files = _sources()
        before = dict(files)
        wf.patch_sources(files, wf.fault("lost_serialization").edits)
        self.assertEqual(files, before)

    def test_sources_exclude_target(self):
        self.assertFalse(any(p.split("/")[0] == "target" for p in _sources()))


class TheSelectors(unittest.TestCase):
    """Each fault's intended test exists in the repository's verification/ suite, and its tag is
    written in the suite or its helpers (so a run can emit it)."""

    def test_selectors_name_existing_tests(self):
        loader = unittest.TestLoader()
        for f in wf.FAULTS:
            suite, names = f.test_id
            if suite == wf.LIB:
                for name in names:
                    with self.subTest(fault=f.name, test=name):
                        path, fn = _lib_test_source(name)
                        self.assertEqual(name.split("::")[1:-1], ["tests"])
                        text = path.read_text(encoding="utf-8")
                        self.assertEqual(len(re.findall(rf"#\[test\]\n    fn {fn}\(\)", text)), 1)
                continue
            path = REPO / "verification" / suite
            self.assertTrue(path.is_file(), path)
            spec = importlib.util.spec_from_file_location(f"_wf_{path.stem}", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            for name in names:
                with self.subTest(fault=f.name, test=name):
                    tests = list(loader.loadTestsFromName(name, mod))
                    self.assertEqual(len(tests), 1)
                    self.assertNotIn("_FailedTest", type(tests[0]).__name__)

    def test_tags_are_written_in_the_suites(self):
        text = "".join(p.read_text(encoding="utf-8") for p in sorted((REPO / "verification").glob("test_witness_m2*.py")))
        text += "".join(p.read_text(encoding="utf-8") for p in sorted((REPO / "verification" / "witness_m2").glob("*.py")))
        for f in wf.FAULTS:
            with self.subTest(fault=f.name):
                if f.test_id[0] == wf.LIB:
                    for name in f.test_id[1]:
                        self.assertIn(f.tag, _lib_test_source(name)[0].read_text(encoding="utf-8"))
                    continue
                # TestQuarantine (crash suite) writes its tags as `self.violated("<row>", ...)`,
                # which fails with `VIOLATION:<row>: ...`.
                built = f'self.violated("{f.tag[len("VIOLATION:"):]}", ' in text
                self.assertTrue(f.tag in text or built, f"{f.tag} is not written in verification/")


OK_RUN = "...\n----------------------------------------------------------------------\nRan 1 test in 3.2s\n\nOK\n"


def _failed(summary, extra=""):
    return f"F\n{extra}\n----------------------------------------------------------------------\nRan 1 test in 3.2s\n\n{summary}\n"


TAG = "VIOLATION:receipt_without_commit"


class TheVerdict(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(wf.verdict(0, OK_RUN), ("passed", 1))

    def test_failures_only(self):
        self.assertEqual(wf.verdict(1, _failed("FAILED (failures=2)")), ("failed", 2))

    def test_errors_are_not_failures(self):
        self.assertEqual(wf.verdict(1, _failed("FAILED (failures=1, errors=1)"))[0], "errored")
        self.assertEqual(wf.verdict(1, _failed("FAILED (errors=1)"))[0], "errored")

    def test_skips_are_neither(self):
        self.assertEqual(wf.verdict(0, OK_RUN.replace("\nOK\n", "\nOK (skipped=1)\n"))[0], "errored")
        self.assertEqual(wf.verdict(1, _failed("FAILED (failures=1, skipped=1)"))[0], "errored")

    def test_no_summary_or_wrong_exit(self):
        self.assertEqual(wf.verdict(-9, "Traceback ...\n")[0], "errored")
        self.assertEqual(wf.verdict(None, "timeout")[0], "errored")
        self.assertEqual(wf.verdict(1, OK_RUN)[0], "errored")
        self.assertEqual(wf.verdict(0, _failed("FAILED (failures=1)"))[0], "errored")

    def test_the_last_summary_counts(self):
        out = "OK\n" + _failed("FAILED (failures=1)")
        self.assertEqual(wf.verdict(1, out), ("failed", 1))
        self.assertEqual(wf.verdict(0, "FAILED (failures=1)\n" + OK_RUN), ("passed", 1))

    def test_ran_count_must_match_when_given(self):
        self.assertEqual(wf.verdict(0, OK_RUN, ran=1), ("passed", 1))
        self.assertEqual(wf.verdict(0, OK_RUN, ran=2)[0], "errored")


CARGO_OK = ("     Running unittests src/lib.rs (target/debug/deps/woven_witness-0)\n\nrunning 1 test\n"
            "test store::tests::t ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 51 filtered out; finished in 0.01s\n\n")
CARGO_FAILED = ("running 1 test\ntest store::tests::t ... FAILED\n\nfailures:\n\n---- store::tests::t stdout ----\n"
                "thread 'store::tests::t' panicked at woven-witness/src/store.rs:886:13:\n"
                "VIOLATION:permit_while_quarantined: AuthorizeReceipt gave a permit\n\n"
                "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 51 filtered out; finished in 0.09s\n\n"
                "error: test failed, to rerun pass `-p woven-witness --lib`\n")


class TheCargoVerdict(unittest.TestCase):
    """`LIB` selectors (final review m1): libtest's summary, read as strictly as unittest's."""

    def test_pass_and_fail(self):
        self.assertEqual(wf.cargo_verdict(0, CARGO_OK, ran=1), ("passed", 1))
        self.assertEqual(wf.cargo_verdict(101, CARGO_FAILED, ran=1), ("failed", 1))

    def test_a_build_failure_is_errored(self):
        self.assertEqual(wf.cargo_verdict(101, "error[E0308]: mismatched types\nerror: could not compile\n")[0],
                         "errored")

    def test_wrong_exit_status_ignored_or_count(self):
        self.assertEqual(wf.cargo_verdict(1, CARGO_FAILED)[0], "errored")
        self.assertEqual(wf.cargo_verdict(101, CARGO_OK)[0], "errored")
        self.assertEqual(wf.cargo_verdict(0, CARGO_OK.replace("0 ignored", "1 ignored"))[0], "errored")
        self.assertEqual(wf.cargo_verdict(0, CARGO_OK, ran=2)[0], "errored")
        self.assertEqual(wf.cargo_verdict(None, CARGO_OK)[0], "errored")
        self.assertEqual(wf.cargo_verdict(0, CARGO_OK + CARGO_OK)[0], "errored", "one test binary only")

    def test_judge_and_the_command(self):
        lib = (wf.LIB, ("store::tests::t",))
        self.assertIs(wf.judge(lib), wf.cargo_verdict)
        self.assertIs(wf.judge((wf.CRASH, ("TestQuarantine.test_q1_first_failure",))), wf.verdict)
        bins = {"release": Path("/r"), "barrier": Path("/b"), "kernel": Path("/k"), "target-test": Path("/t")}
        argv, cwd, env = wf.selector_command(REPO, Path("/w"), "x", lib, bins)
        self.assertEqual(argv, ["cargo", "test", "--locked", "--offline", "-p", "woven-witness", "--lib", "--",
                                "--exact", "store::tests::t"])
        self.assertEqual((cwd, env["CARGO_TARGET_DIR"]), (Path("/k"), "/t"))

    def test_caught_with_the_cargo_judge(self):
        tag = "VIOLATION:permit_while_quarantined"
        base = wf.Run(0, CARGO_OK)
        self.assertEqual(wf.caught(True, wf.Run(101, CARGO_FAILED), tag, base, ran=1, judge=wf.cargo_verdict),
                         (True, "caught"))
        self.assertFalse(wf.caught(True, wf.Run(101, CARGO_FAILED), tag, base, ran=1)[0], "unittest's judge")
        self.assertFalse(wf.caught(True, wf.Run(101, CARGO_FAILED.replace(tag, "VIOLATION:x")), tag, base, ran=1,
                                   judge=wf.cargo_verdict)[0])


class TheCaughtPredicate(unittest.TestCase):
    BASE = wf.Run(0, OK_RUN)
    HIT = wf.Run(1, _failed("FAILED (failures=1)", f"AssertionError: {TAG}: a receipt for A1 ..."))

    def test_caught(self):
        self.assertEqual(wf.caught(True, self.HIT, TAG, self.BASE, ran=1), (True, "caught"))

    def test_rejects_an_errors_run(self):
        run = wf.Run(1, _failed("FAILED (failures=1, errors=1)", f"AssertionError: {TAG}: ..."))
        self.assertFalse(wf.caught(True, run, TAG, self.BASE, ran=1)[0])

    def test_rejects_a_setup_failure(self):
        """Final review m3: a run that reports a setup failure is not a catch, even with the tag."""
        run = wf.Run(1, _failed("FAILED (failures=1)", f"AssertionError: Q6 SETUP FAILURE (not a violation): B never "
                                                       f"reached B0\n{TAG}"))
        ok, why = wf.caught(True, run, TAG, self.BASE, ran=1)
        self.assertFalse(ok)
        self.assertIn("setup", why)

    def test_rejects_a_run_without_the_tag(self):
        run = wf.Run(1, _failed("FAILED (failures=1)", "AssertionError: VIOLATION:commit_without_fsync: ..."))
        self.assertFalse(wf.caught(True, run, TAG, self.BASE, ran=1)[0])

    def test_rejects_a_longer_tag(self):
        run = wf.Run(1, _failed("FAILED (failures=1)", f"AssertionError: {TAG}_elsewhere: ..."))
        self.assertFalse(wf.caught(True, run, TAG, self.BASE, ran=1)[0])

    def test_rejects_a_run_that_passes(self):
        self.assertFalse(wf.caught(True, wf.Run(0, OK_RUN + TAG), TAG, self.BASE, ran=1)[0])

    def test_rejects_a_build_failure(self):
        ok, why = wf.caught(False, None, TAG, self.BASE, ran=1)
        self.assertFalse(ok)
        self.assertIn("build", why)

    def test_rejects_a_crash_or_timeout(self):
        self.assertFalse(wf.caught(True, wf.Run(-9, TAG + "\n"), TAG, self.BASE, ran=1)[0])
        self.assertFalse(wf.caught(True, wf.Run(None, TAG + "\ntimeout"), TAG, self.BASE, ran=1)[0])

    def test_rejects_when_the_unpatched_tree_does_not_pass(self):
        self.assertFalse(wf.caught(True, self.HIT, TAG, self.HIT, ran=1)[0])
        self.assertFalse(wf.caught(True, self.HIT, TAG, None, ran=1)[0])

    # Task 11 review, Minor 2: caught() itself enforces the number of tests the selector names.
    def test_the_ran_count_is_required(self):
        with self.assertRaises(TypeError):
            wf.caught(True, self.HIT, TAG, self.BASE)   # no ran=

    def test_rejects_a_baseline_that_ran_another_count(self):
        ok, why = wf.caught(True, self.HIT, TAG, self.BASE, ran=2)
        self.assertFalse(ok)
        self.assertIn("unpatched", why)

    def test_rejects_a_patched_run_that_ran_another_count(self):
        base2 = wf.Run(0, OK_RUN.replace("Ran 1 test in", "Ran 2 tests in"))
        ok, why = wf.caught(True, self.HIT, TAG, base2, ran=2)
        self.assertFalse(ok)
        self.assertIn("ran 1 tests, not 2", why)


if __name__ == "__main__":
    unittest.main()
