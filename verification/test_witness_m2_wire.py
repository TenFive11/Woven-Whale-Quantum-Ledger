"""Milestone 2 framing and authentication suite (spec 4.2, 4.3, 8.2, 8.3: F1 to F74, A1 to A14).

Every case is measured on the reference first: `verification/witness_m2/record_reference.py
--write` ran it once on the Python witness (the pinned runner's `--witness` daemon) and committed
the outcome to `verification/witness_m2/reference_outcomes.json`, with the Python, OpenSSL and
SQLite versions and the machine's load. Each case is one of three classes (spec 9, parity
accounting): exact, accepted (a spec 4.4 row, with its semantic invariants checked) or
unexpected. Each case test asserts:
- the reference still gives the recorded outcome (a changed reference outcome fails; it is never
  re-recorded silently);
- exact (no divergence recorded): the Rust witness (`$WOVEN_WITNESS_BIN`, the default-feature
  release build) gives the same outcome;
- accepted (`"divergence": "<spec 4.4 row>"` recorded): the row is the one `record_reference.ACCEPTED`
  gives the case, Rust gives the recorded `rust` outcome, and O_semantic holds on both witnesses
  (`record_reference.semantic_problems`: no request executed beyond the case's own legitimate
  commit, no signed evidence, no authentication bypass);
- anything else is unexpected, and fails.
Accepted cases are never counted as exact passes: `TestAccounting` prints N_exact, N_accepted and
N_unexpected and requires N_total = N_exact + N_accepted + N_unexpected with N_unexpected = 0.
Times are compared at +-0.3 s. Every case runs against a fresh witness process.

Run from a temp dir, never with -O:
    cd "$(mktemp -d)" && WOVEN_WITNESS_BIN=<repo>/kernel/target/release/woven-witness \\
        python3 -I -W error::ResourceWarning <repo>/verification/test_witness_m2_wire.py
Stdlib only. Certificates and keys are generated at test time in a temp dir.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verification"))

from witness_m2 import record_reference as rr  # noqa: E402

RUN_ROOT = None
LAB = None
_RECORDED = None
ACCOUNT = {"exact": [], "accepted": [], "unexpected": []}


def setUpModule():
    global RUN_ROOT, LAB
    RUN_ROOT = Path(tempfile.mkdtemp(prefix="woven-m2-t8-"))
    LAB = rr.open_lab(RUN_ROOT / "lab")


def tearDownModule():
    if LAB is not None:
        LAB.close()
    if RUN_ROOT is not None:
        shutil.rmtree(RUN_ROOT, ignore_errors=True)


def recorded():
    """The committed reference outcomes. A missing file fails every case."""
    global _RECORDED
    if _RECORDED is None:
        _RECORDED = json.loads(rr.RECORDED.read_text(encoding="utf-8"))
    return _RECORDED


class TestRecordedFile(unittest.TestCase):
    def test_recorded_file_covers_every_case(self):
        rec = recorded()
        self.assertLessEqual({"python", "openssl", "sqlite", "load_before", "load_after"}, set(rec["env"]))
        self.assertEqual(sorted(rec["cases"]), sorted(rr.CASES))
        acc = rec["accounting"]
        self.assertEqual(acc["total"], len(rr.CASES))
        self.assertEqual(acc["exact"] + acc["accepted"] + acc["unexpected"], acc["total"])
        self.assertEqual(acc["unexpected"], 0)
        self.assertEqual(acc["accepted"], sum("divergence" in r for r in rec["cases"].values()))
        for case, r in rec["cases"].items():
            if "divergence" in r:
                self.assertIn(case, rr.ACCEPTED, f"{case}: a divergence spec 4.4 does not list")
                self.assertEqual(r["divergence"], rr.ACCEPTED[case])
                self.assertIn("rust", r)
                self.assertFalse(rr.same(rr.reference_part(r), r["rust"]),
                                 f"{case}: marked divergent but the recorded outcomes agree")
            else:
                self.assertNotIn("rust", r)
        for case in ("A7", "A8"):   # owner's ruling: recorded divergences, with their evidence
            self.assertEqual(set(rec["cases"][case].get("policy", {})),
                             {"certificate_profile", "openssl", "webpki", "rationale", "compatibility"}, case)

    def test_leaf_policy_evidence(self):
        # The measured parts of the A7/A8 evidence still hold: the certificate profile, and the
        # verdict of the reference's OpenSSL server context.
        for case, variant in (("A7", "catrue"), ("A8", "keyenc")):
            got = rr.leaf_policy_evidence(LAB, variant)
            self.assertEqual(got, recorded()["cases"][case]["policy"], case)

    def test_recorded_env(self):
        # The reference runs on the interpreter running this file, with its ssl and sqlite3. The
        # recorded environment is evidence, not a precondition: a reference outcome that differs
        # in another environment fails its case.
        print(f"\nrecorded env: {json.dumps(recorded()['env'])}\nthis env:     {json.dumps(rr.env())}",
              file=sys.stderr)
        self.assertTrue(all(isinstance(recorded()["env"][k], str) and recorded()["env"][k]
                            for k in ("python", "openssl", "sqlite")))


class _CaseTest(unittest.TestCase):
    maxDiff = None

    def check(self, case):
        try:
            self._check(case)
        except BaseException:
            ACCOUNT["unexpected"].append(case)
            raise

    def _check(self, case):
        rec = recorded()["cases"][case]
        ref = rr.reference_part(rec)
        py = rr.outcome(case, "python", LAB)
        self.assertTrue(rr.same(py, ref), f"{case}: the reference no longer gives the recorded outcome\n"
                        f"  recorded: {json.dumps(ref)}\n  python:   {json.dumps(py)}")
        rs = rr.outcome(case, "rust", LAB)
        cls, why = rr.classify(case, py, rs)
        if "divergence" in rec:
            self.assertEqual(rec["divergence"], rr.ACCEPTED.get(case), f"{case}: not a listed divergence")
            self.assertEqual(cls, "accepted", f"{case}: recorded as accepted ({rec['divergence']}), measured {cls}: "
                             f"{why}\n  rust: {json.dumps(rs)}")
            self.assertEqual(why, rec["divergence"])
            self.assertTrue(rr.same(rs, rec["rust"]), f"{case} ({rec['divergence']}): Rust is not the recorded "
                            f"Rust outcome\n  recorded rust: {json.dumps(rec['rust'])}\n  rust:          {json.dumps(rs)}")
            self.assertEqual(rr.semantic_problems(case, py, rs), [])
            ACCOUNT["accepted"].append(case)
            print(f"\n{case}: ACCEPTED, not exact ({rec['divergence']})", file=sys.stderr)
        else:
            self.assertEqual(cls, "exact", f"{case}: Rust differs from the reference ({why})\n"
                             f"  reference: {json.dumps(ref)}\n  rust:      {json.dumps(rs)}")
            ACCOUNT["exact"].append(case)


class TestFraming(_CaseTest):
    """F1 to F74 (spec 8.2; F14 to F17 by rulings R5 and R6; F18 to F20 and the malformed-record
    cases F21 to F74 from Task 8a)."""


class TestAuthentication(_CaseTest):
    """A1 to A14 (spec 8.3; A14, SHA-1, from the spec 4.3 table)."""


def _add_case_tests():
    for case in rr.CASES:
        def t(self, case=case):
            self.check(case)
        t.__name__ = f"test_{case.lower()}"
        t.__doc__ = f"{case}: {rr.CASES[case]}"
        setattr(TestFraming if case.startswith("F") else TestAuthentication, t.__name__, t)


_add_case_tests()


class TestTls(unittest.TestCase):
    def test_group_and_tickets(self):
        got = {impl: rr.group_and_tickets(impl, LAB) for impl in ("python", "rust")}
        print("\nnegotiated group and session tickets: " + json.dumps(got, sort_keys=True), file=sys.stderr)
        rec = recorded().get("tls", {})
        print("recorded: " + json.dumps(rec, sort_keys=True), file=sys.stderr)
        for impl, g in got.items():
            self.assertEqual(g["tickets"], 2, f"{impl}: {g}")


class TestAccounting(unittest.TestCase):
    """Runs after every case test (load_tests): the three-way totals of this run."""

    def test_accounting(self):
        n = {k: len(v) for k, v in ACCOUNT.items()}
        total = len(rr.CASES)
        print(f"\nN_total={total} N_exact={n['exact']} N_accepted={n['accepted']} N_unexpected={n['unexpected']}"
              f"\naccepted: {', '.join(f'{c} ({rr.ACCEPTED[c]})' for c in ACCOUNT['accepted'])}"
              f"\nunexpected: {ACCOUNT['unexpected']}", file=sys.stderr)
        self.assertEqual(n["exact"] + n["accepted"] + n["unexpected"], total, "not every case ran")
        self.assertEqual(n["unexpected"], 0, ACCOUNT["unexpected"])
        self.assertFalse(set(ACCOUNT["exact"]) & set(ACCOUNT["accepted"]))
        rec = recorded()["accounting"]
        self.assertEqual((n["exact"], n["accepted"]), (rec["exact"], rec["accepted"]))


class TestProcesses(unittest.TestCase):
    def test_no_leftover_processes(self):
        mine = str(RUN_ROOT).encode()
        left = []
        for d in Path("/proc").iterdir():
            if not d.name.isdigit():
                continue
            try:
                argv = (d / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if any(mine in a for a in argv):
                left.append((d.name, [a.decode("utf-8", "replace") for a in argv if a]))
        self.assertEqual(left, [], "witness processes of this run are still alive")


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for case in (TestRecordedFile, TestFraming, TestAuthentication, TestAccounting, TestTls, TestProcesses):
        suite.addTests(loader.loadTestsFromTestCase(case))
    return suite


if __name__ == "__main__":
    unittest.main()
