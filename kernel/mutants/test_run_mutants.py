"""Fast self-check of run_mutants.py's own logic (no cargo). Stdlib unittest.

Run from a temp dir:  python3 -I kernel/mutants/test_run_mutants.py
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_mutants as rm  # noqa: E402


class ApplyMutant(unittest.TestCase):
    def test_replaces_exactly_the_marker_line(self):
        src = "a\nlet x = 1; // guard:foo\nb\n"
        out = rm.apply_mutant(src, "foo", "let x = 2; // guard:foo")
        self.assertEqual(out, "a\nlet x = 2; // guard:foo\nb\n")

    def test_replacement_is_the_whole_line_indentation_included(self):
        src = "fn f() {\n    old(); // guard:foo\n}\n"
        self.assertEqual(rm.apply_mutant(src, "foo", "    new(); // guard:foo"),
                         "fn f() {\n    new(); // guard:foo\n}\n")

    def test_missing_marker_fails(self):
        with self.assertRaises(rm.MarkerError):
            rm.apply_mutant("a\nb\n", "foo", "x // guard:foo")

    def test_duplicated_marker_fails(self):
        with self.assertRaises(rm.MarkerError):
            rm.apply_mutant("a // guard:foo\nb // guard:foo\n", "foo", "x // guard:foo")

    def test_prefix_marker_is_not_a_match(self):
        with self.assertRaises(rm.MarkerError):
            rm.apply_mutant("a // guard:foobar\n", "foo", "x // guard:foo")

    def test_replacement_must_carry_the_marker(self):
        with self.assertRaises(rm.MarkerError):
            rm.apply_mutant("a // guard:foo\n", "foo", "x")

    def test_replacement_must_differ(self):
        with self.assertRaises(rm.MarkerError):
            rm.apply_mutant("a // guard:foo\n", "foo", "a // guard:foo")

    def test_find_in_tree(self):
        files = {"p/a.rs": "x // guard:foo\n", "p/b.rs": "y\n"}
        self.assertEqual(rm.locate(files, "foo"), "p/a.rs")
        with self.assertRaises(rm.MarkerError):
            rm.locate(files, "bar")
        files["p/b.rs"] = "z // guard:foo\n"
        with self.assertRaises(rm.MarkerError):
            rm.locate(files, "foo")


class CaughtRule(unittest.TestCase):
    D = [{"id": "v1", "step": 0, "field": "outcome"}, {"id": "v2", "step": 1, "field": "sig_hex"}]

    def test_caught_on_intended_pair(self):
        self.assertTrue(rm.caught(self.D, ("v1", "outcome")))
        self.assertTrue(rm.caught(self.D, ("v2", "sig_hex")))

    def test_wrong_field_not_caught(self):
        self.assertFalse(rm.caught(self.D, ("v1", "sig_hex")))

    def test_wrong_vector_not_caught(self):
        self.assertFalse(rm.caught(self.D, ("v3", "outcome")))

    def test_other_disagreements_do_not_count(self):
        self.assertEqual(rm.others(self.D, ("v1", "outcome")), 1)

    def test_empty_not_caught(self):
        self.assertFalse(rm.caught([], ("v1", "outcome")))


class Table(unittest.TestCase):
    def test_seven_mutants_with_markers_and_intents(self):
        self.assertEqual([m.marker for m in rm.MUTANTS],
                         ["monotonic", "equal_seq", "last_key_wins", "ensure_ascii",
                          "sort_keys", "bool_not_int", "silence"])
        for m in rm.MUTANTS:
            self.assertTrue(m.replacement.rstrip().endswith("// guard:" + m.marker), m.marker)
            self.assertEqual(len(m.replacement.splitlines()), 1)
        self.assertEqual({m.marker: m.intended for m in rm.MUTANTS}, {
            "monotonic": ("hw-reg-seq", "outcome"),
            "equal_seq": ("hw-conflict-lock_val", "outcome"),
            "last_key_wins": ("hw-dup-seq", "watermark_after"),
            "ensure_ascii": ("hw-lv-astral-del-solidus", "signed_body_b64"),
            "sort_keys": ("hw-adv-fresh", "signed_body_b64"),
            "bool_not_int": ("hw-bad-height-bool", "outcome"),
            "silence": ("hw-sil-invalid-utf8", "outcome"),
        })

    def test_verdict_line_and_exit(self):
        self.assertEqual(rm.summary(7), "7 of 7 mutants caught at their intended comparison")
        self.assertEqual(rm.summary(6), "6 of 7 mutants caught at their intended comparison")


if __name__ == "__main__":
    unittest.main()
