"""Fast self-check of run_strict_faults.py's own logic (no cargo). Stdlib unittest.

Run from a temp dir:  python3 -I kernel/mutants/test_run_strict_faults.py
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_mutants as rm  # noqa: E402
import run_strict_faults as sf  # noqa: E402
import run_witness_faults as wf  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
BOUNDARY = REPO / "kernel" / "woven-kernel" / "src" / "strict" / "mod.rs"
TESTS = REPO / "kernel" / "woven-kernel" / "src" / "strict" / "tests.rs"
CORPUS_TEST = REPO / "kernel" / "woven-kernel" / "tests" / "strict_corpus.rs"

# The brief's ten clauses, split and completed by the review (m-1, m-2), in the runner's order.
NAMES = ["key_length", "sig_length", "canonicality", "y_range", "on_curve", "negative_zero", "reencoding",
         "scalar_bound", "a_subgroup", "r_subgroup", "a_identity", "r_identity", "equation",
         "cache_policy_binding", "key_policy_binding"]

# Reason code -> the Rust variant a direct test must name.
VARIANT = {
    "KEY_LENGTH": "KeyLength", "SIG_LENGTH": "SigLength", "A_NOT_ON_CURVE": "ANotOnCurve",
    "A_REENCODING_MISMATCH": "AReencodingMismatch", "A_Y_OUT_OF_RANGE": "AYOutOfRange", "A_NEGATIVE_ZERO": "ANegativeZero",
    "S_OUT_OF_RANGE": "SOutOfRange", "A_NOT_PRIME_ORDER": "ANotPrimeOrder", "R_NOT_PRIME_ORDER": "RNotPrimeOrder",
    "A_IDENTITY": "AIdentity", "R_IDENTITY": "RIdentity", "EQUATION": "Equation",
    "POLICY_MISMATCH": "PolicyMismatch",
}


def _sources():
    return wf.kernel_sources(REPO / "kernel")


def _test_body(name):
    """The source of `fn name()` in tests.rs, up to the next `#[test]`."""
    text = TESTS.read_text(encoding="utf-8")
    m = re.search(r"#\[test\]\s*\nfn " + re.escape(name) + r"\(\)", text)
    assert m, f"no #[test] fn {name} in tests.rs"
    nxt = text.find("#[test]", m.end())
    return text[m.start(): nxt if nxt != -1 else len(text)]


class Table(unittest.TestCase):
    def test_the_fault_table(self):
        self.assertEqual([f.name for f in sf.FAULTS], NAMES)
        self.assertEqual(sf.summary(len(NAMES)), f"{len(NAMES)} of {len(NAMES)} strict faults caught at their intended reason")

    def test_every_strict_marker_is_planted(self):
        markers = set(re.findall(r"// guard:(strict_[a-z_]+)\s*$", BOUNDARY.read_text(encoding="utf-8"), re.M))
        planted = {m for f in sf.FAULTS for m, _ in f.edits}
        self.assertEqual(len(markers), 14)
        self.assertEqual(planted, markers)

    def test_each_marker_is_located_exactly_once_in_the_boundary(self):
        files = _sources()
        for f in sf.FAULTS:
            for marker, _ in f.edits:
                self.assertEqual(rm.locate(files, marker), "woven-kernel/src/strict/mod.rs", marker)

    def test_each_patch_changes_exactly_its_marker_lines(self):
        files = _sources()
        for f in sf.FAULTS:
            patched = wf.patch_sources(files, f.edits)
            self.assertEqual(list(patched), ["woven-kernel/src/strict/mod.rs"], f.name)
            before = files["woven-kernel/src/strict/mod.rs"].split("\n")
            after = patched["woven-kernel/src/strict/mod.rs"].split("\n")
            self.assertEqual(len(before), len(after))
            changed = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
            self.assertEqual(len(changed), len(f.edits), f.name)
            self.assertEqual(len({m for m, _ in f.edits}), len(f.edits), f.name)
            for i in changed:
                self.assertRegex(after[i], r"// guard:strict_[a-z_]+$")

    def test_each_selector_names_existing_tests_that_name_the_reason(self):
        for f in sf.FAULTS:
            self.assertTrue(f.tests, f.name)
            for t in f.tests:
                self.assertTrue(t.startswith(sf.T), t)
                body = _test_body(t.removeprefix(sf.T))
                if f.tag.startswith("VIOLATION:strict:"):
                    code = f.tag.split(":", 2)[2]
                    self.assertIn("Reason::" + VARIANT[code], body, (f.name, t))
                else:
                    self.assertIn(f.tag, body, (f.name, t))

    def test_tags_are_printed_by_the_tests(self):
        text = TESTS.read_text(encoding="utf-8")
        self.assertIn('format!("VIOLATION:strict:{} {what}: got {got:?}", want.code())', text)
        self.assertIn("VIOLATION:strict_cache:policy_unbound", text)
        self.assertIn('println!("VIOLATION:corpus:{want}', CORPUS_TEST.read_text(encoding="utf-8"))
        for f in sf.FAULTS:
            if f.corpus_tag is not None:
                self.assertEqual(f.corpus_tag.split(":", 2)[2], f.tag.split(":", 2)[2], f.name)


def _out(word, passed, failed, ran, extra=""):
    return (f"running {ran} tests\n{extra}\ntest result: {word}. {passed} passed; {failed} failed; 0 ignored; "
            f"0 measured; 10 filtered out; finished in 0.1s\n")


class Caught(unittest.TestCase):
    TAG = "VIOLATION:strict:A_IDENTITY"
    BASE = sf.Run(0, _out("ok", 1, 0, 1))

    def test_caught(self):
        run = sf.Run(101, _out("FAILED", 0, 1, 1, f"panicked: {self.TAG} a_not_identity clause: got Ok(())"))
        self.assertTrue(sf.caught(True, run, self.TAG, self.BASE, ran=1))

    def test_not_caught_without_the_tag_or_with_a_longer_one(self):
        run = sf.Run(101, _out("FAILED", 0, 1, 1, "panicked: VIOLATION:strict:A_IDENTITY_X"))
        self.assertFalse(sf.caught(True, run, self.TAG, self.BASE, ran=1))
        run = sf.Run(101, _out("FAILED", 0, 1, 1, "panicked: something else"))
        self.assertFalse(sf.caught(True, run, self.TAG, self.BASE, ran=1))

    def test_not_caught_when_the_baseline_fails_or_the_build_fails(self):
        run = sf.Run(101, _out("FAILED", 0, 1, 1, self.TAG))
        self.assertFalse(sf.caught(True, run, self.TAG, sf.Run(101, _out("FAILED", 0, 1, 1)), ran=1))
        self.assertFalse(sf.caught(False, run, self.TAG, self.BASE, ran=1))
        self.assertFalse(sf.caught(True, sf.Run(101, "error[E0425]: cannot find value\n" + self.TAG), self.TAG,
                                   self.BASE, ran=1))
        self.assertFalse(sf.caught(True, sf.Run(None, "timeout"), self.TAG, self.BASE, ran=1))

    def test_not_caught_when_a_test_still_passes_or_the_count_differs(self):
        run = sf.Run(101, _out("FAILED", 1, 1, 2, self.TAG))
        self.assertFalse(sf.caught(True, run, self.TAG, sf.Run(0, _out("ok", 2, 0, 2)), ran=2))
        run = sf.Run(101, _out("FAILED", 0, 1, 1, self.TAG))
        self.assertFalse(sf.caught(True, run, self.TAG, self.BASE, ran=2))

    def test_corpus_result(self):
        tag = "VIOLATION:corpus:A_IDENTITY"
        run = sf.Run(101, _out("FAILED", 0, 2, 2, f"{tag} 9 vectors, first: x"))
        words, hit = sf.corpus_result(run, tag)
        self.assertTrue(hit)
        self.assertIn("A_IDENTITY", words)
        words, hit = sf.corpus_result(sf.Run(0, _out("ok", 2, 0, 2)), tag)
        self.assertFalse(hit)
        self.assertIn("passed", words)
        words, hit = sf.corpus_result(run, None)
        self.assertFalse(hit)
        one = sf.Run(101, _out("FAILED", 1, 1, 2, f"{tag} 9 vectors, first: x"))
        self.assertTrue(sf.corpus_result(one, tag)[1])
        self.assertFalse(sf.corpus_result(sf.Run(101, "error[E0425]\n" + tag), tag)[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
