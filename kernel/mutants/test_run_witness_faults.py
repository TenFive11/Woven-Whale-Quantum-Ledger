"""Fast self-check of run_witness_faults.py's own logic (no cargo, no witness). Stdlib unittest.

Run from a temp dir:  python3 -I kernel/mutants/test_run_witness_faults.py
"""
import importlib.util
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


class TheFaults(unittest.TestCase):
    # M2.1 Task 4: the 9 of spec 8.7 (the durability ones on the spec 12.5 markers),
    # quarantine_bypass (spec 12.7), and the signing race (controller ruling 1 and the Task 4
    # review, I1 to I3): released at AuthorizeReceipt (decoy permit), re-locked without a re-check
    # (window spanning BQ), checked at Emit, signed outside the permit on the shared receipt
    # path, on the replay arm only and on the QUERY arm: 16.
    NAMES = ["receipt_before_commit", "pin_unenforced", "cross_validator", "equal_seq_accept", "sync_off",
             "query_swap", "lost_serialization", "extra_downgrade", "barrier_removed", "quarantine_bypass",
             "released_at_authorize", "relocked_without_recheck", "checked_at_emit", "signed_outside_permit",
             "replay_signed_outside_permit", "query_signed_outside_permit"]
    SIGNING = NAMES[10:]

    def test_sixteen_faults_with_distinct_names(self):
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
        self.assertEqual(shared, {"VIOLATION:signed_after_quarantine": self.SIGNING})
        self.assertEqual(len(by_tag), 11)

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
                self.assertEqual((wf.fault(name).test_id, wf.fault(name).tag),
                                 (q(test), "VIOLATION:signed_after_quarantine"))
        self.assertEqual(wf.fault("receipt_before_commit").test_id, (wf.CRASH, ("TestCrashCuts.test_c4",)))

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


class TheCaughtPredicate(unittest.TestCase):
    BASE = wf.Run(0, OK_RUN)
    HIT = wf.Run(1, _failed("FAILED (failures=1)", f"AssertionError: {TAG}: a receipt for A1 ..."))

    def test_caught(self):
        self.assertEqual(wf.caught(True, self.HIT, TAG, self.BASE, ran=1), (True, "caught"))

    def test_rejects_an_errors_run(self):
        run = wf.Run(1, _failed("FAILED (failures=1, errors=1)", f"AssertionError: {TAG}: ..."))
        self.assertFalse(wf.caught(True, run, TAG, self.BASE, ran=1)[0])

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
