#!/usr/bin/env python3
"""The committed M4 probe records agree with the README and with the repository (stdlib only).

    python3 -I verification/test_m4_probe_records.py -v      (from any directory; never with -O)

The guard-removal probe (docs/research/m4-effect-signer/redundant_guards.py) takes about 50 minutes,
so this test never reruns it. It reads only committed files and checks three things:

1. Records (redundant-guards.out): one JSON record for the control and one per probe case, in the
   probe's order; every case record carries the owner's required fields (baseline_distinct_states,
   distinct_state_delta, guard_trigger_count, monitor_sha256, python_optimize,
   transitions_enabled_by_removal) and the derived ones agree with the control (the baseline, the
   delta, the trigger count, passes = enabled + refused later); every run applied the ten checks
   of search.CHECKS, exhausted its queue, found no violation, exited 0 and ran without -O; each
   case's classification is what the probe's own classify() gives for that record.
2. Repository: the monitor hashes in every record equal the SHA-256 of today's search.py,
   abstract_core.py and receipts.py; the control's copy hash equals today's effect_signer.py; the
   control's refusal counts equal summary.json (rounds_3). A change to any of those files makes
   the records stale, and this test says so instead of letting the README describe other code.
3. README section 2.2.1 ("The probe: surviving mutants, not kills"): the probe table has one row
   per record, in order, and every cell equals the record (guard, trigger count, distinct states,
   delta, generated states, queue, violations, exit, seconds, passes, enabled, refused later,
   copy-hash prefix, outcome); the monitor-hash prefixes quoted under the table equal the records.

Each check returns a list of problems, so the negative controls below can seed a discrepancy and
expect it to be reported (the failing-first evidence for this test).
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DOC = ROOT / "docs" / "research" / "m4-effect-signer"
SIGNER = HERE / "m4_signer"
RECORDS = DOC / "redundant-guards.out"
README = DOC / "README.md"
SUMMARY = DOC / "summary.json"
PROBE = DOC / "redundant_guards.py"
MONITOR_FILES = ("search.py", "abstract_core.py", "receipts.py")
REQUIRED_CASE_FIELDS = (
    "baseline_distinct_states",
    "distinct_state_delta",
    "guard_trigger_count",
    "monitor_sha256",
    "python_optimize",
    "transitions_enabled_by_removal",
    "guard_passes",
    "passes_refused_by_a_later_guard",
    "classification",
)
RUN_FIELDS = (
    "case", "guard", "checks", "config", "copy_sha256", "distinct_states", "generated_states",
    "queue_exhausted", "violations", "refusals", "seconds", "exit", "monitor_sha256",
    "python_optimize",
)
TABLE_HEADER = "| Guard removed |"
SECTION = "##### The probe: surviving mutants, not kills"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def probe_module():
    """The probe's own module, for CASES, CONTROL and classify(). Its main() is not run."""
    spec = importlib.util.spec_from_file_location("m4_redundant_guards_probe", PROBE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def monitor_checks() -> list:
    """search.CHECKS read from the source, so the test does not import the signer package."""
    tree = ast.parse((SIGNER / "search.py").read_text(encoding="utf-8"))
    for node in tree.body:
        targets = getattr(node, "targets", None) or [getattr(node, "target", None)]
        if any(isinstance(t, ast.Name) and t.id == "CHECKS" for t in targets if t is not None):
            return list(ast.literal_eval(node.value))
    raise AssertionError("search.py defines no CHECKS")


def parse_records(text: str) -> list:
    """The JSON records: every line that starts with '{' (the trailer is `time` output)."""
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


def record_problems(records: list, probe, checks: list) -> list:
    problems = []
    names = [r.get("case") for r in records]
    expected = [probe.CONTROL, *probe.CASES]
    if names != expected:
        return [f"cases {names}, expected {expected} in the probe's order"]
    control = records[0]
    for r in records:
        case = r["case"]
        missing = [f for f in RUN_FIELDS if f not in r]
        if missing:
            problems.append(f"{case}: missing run fields {missing}")
            continue
        if r["checks"] != checks:
            problems.append(f"{case}: checks {r['checks']} differ from search.CHECKS")
        if r["config"] != {"mutation": None, "rounds": [0, 1, 2], "values": ["A", "B"]}:
            problems.append(f"{case}: config {r['config']}")
        if r["queue_exhausted"] is not True:
            problems.append(f"{case}: queue not exhausted")
        if r["violations"] != []:
            problems.append(f"{case}: violations {r['violations']}")
        if r["exit"] != 0:
            problems.append(f"{case}: exit {r['exit']}")
        if r["python_optimize"] != 0:
            problems.append(f"{case}: python_optimize {r['python_optimize']}")
        if sorted(r["monitor_sha256"]) != sorted(MONITOR_FILES):
            problems.append(f"{case}: monitor_sha256 names {sorted(r['monitor_sha256'])}")
        if r["monitor_sha256"] != control["monitor_sha256"]:
            problems.append(f"{case}: monitor hashes differ from the control's")
        if case == probe.CONTROL:
            if r["guard"] is not None or r["replaced"] is not None:
                problems.append("control: names a guard")
            continue
        missing = [f for f in REQUIRED_CASE_FIELDS if f not in r]
        if missing:
            problems.append(f"{case}: missing required fields {missing}")
            continue
        old, new = probe.CASES[case]
        if r["replaced"] != [old, new] or old != f'raise Refused("{r["guard"]}")':
            problems.append(f"{case}: replaced {r['replaced']} does not match the probe's case")
        if r["baseline_distinct_states"] != control["distinct_states"]:
            problems.append(f"{case}: baseline_distinct_states {r['baseline_distinct_states']}")
        if r["distinct_state_delta"] != r["distinct_states"] - control["distinct_states"]:
            problems.append(f"{case}: distinct_state_delta {r['distinct_state_delta']}")
        if r["guard_trigger_count"] != control["refusals"].get(r["guard"], 0):
            problems.append(f"{case}: guard_trigger_count {r['guard_trigger_count']}")
        if r["guard_passes"] != r["transitions_enabled_by_removal"] + r["passes_refused_by_a_later_guard"]:
            problems.append(f"{case}: guard_passes is not enabled + refused later")
        if r["classification"] != probe.classify(r):
            problems.append(f"{case}: classification {r['classification']!r}, classify() gives "
                            f"{probe.classify(r)!r}")
    return problems


def repository_problems(records: list, summary: dict) -> list:
    problems = []
    today = {f: sha256(SIGNER / f) for f in MONITOR_FILES}
    for r in records:
        if r.get("monitor_sha256") != today:
            problems.append(f"{r.get('case')}: monitor hashes differ from today's monitor files "
                            "(the records are stale: rerun the probe)")
    control = records[0]
    if control.get("copy_sha256") != sha256(SIGNER / "effect_signer.py"):
        problems.append("control: copy hash differs from today's effect_signer.py (stale records)")
    if control.get("refusals") != summary["baseline"]["rounds_3"]["refusals"]:
        problems.append("control: refusal counts differ from summary.json rounds_3")
    if control.get("distinct_states") != summary["baseline"]["rounds_3"]["states"]:
        problems.append("control: distinct states differ from summary.json rounds_3")
    return problems


def readme_section(readme: str) -> str:
    start = readme.index(SECTION)
    end = readme.index("\n### ", start)
    return readme[start:end]


def table_rows(section: str) -> list:
    lines = section.splitlines()
    head = next(i for i, line in enumerate(lines) if line.startswith(TABLE_HEADER))
    rows = []
    for line in lines[head + 2:]:
        if not line.startswith("|"):
            break
        rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows


def number(n) -> str:
    return "" if n is None else f"{n:,}"


def expected_row(r: dict) -> list:
    control = r["case"] == "control"
    return [
        "none (control)" if control else r["guard"],
        "" if control else number(r["guard_trigger_count"]),
        number(r["distinct_states"]),
        "" if control else f"{r['distinct_state_delta']:+,}",
        number(r["generated_states"]),
        "yes" if r["queue_exhausted"] else "no",
        "none" if not r["violations"] else ", ".join(r["violations"]),
        str(r["exit"]),
        f"{r['seconds']} s",
        number(r["guard_passes"]),
        number(r["transitions_enabled_by_removal"]),
        number(r["passes_refused_by_a_later_guard"]),
        f"`{r['copy_sha256'][:12]}`",
        "control" if control else r["classification"].split(":")[0],
    ]


def readme_problems(readme: str, records: list) -> list:
    try:
        section = readme_section(readme)
        rows = table_rows(section)
    except (ValueError, StopIteration):
        return ["README: section 2.2.1 probe table not found"]
    problems = []
    if len(rows) != len(records):
        problems.append(f"README table has {len(rows)} rows, the records {len(records)}")
    for row, r in zip(rows, records):
        try:
            want = expected_row(r)
        except KeyError as missing:
            problems.append(f"README row {r.get('case')}: the record has no {missing}")
            continue
        if row != want:
            diffs = [f"{w!r} (README {g!r})" for g, w in zip(row, want) if g != w]
            if len(row) != len(want):
                diffs.append(f"{len(row)} cells, expected {len(want)}")
            problems.append(f"README row {r['case']}: expected " + "; ".join(diffs))
    hashes = records[0].get("monitor_sha256", {})
    for name in MONITOR_FILES:
        quoted = f"`{name}` (`{hashes.get(name, '')[:12]}`)"
        if not hashes.get(name) or quoted not in section.replace("\n", " "):
            problems.append(f"README: monitor hash of {name} not quoted as {quoted}")
    return problems


class Committed(unittest.TestCase):
    """The committed records, README and repository agree."""

    @classmethod
    def setUpClass(cls):
        cls.probe = probe_module()
        cls.checks = monitor_checks()
        cls.records = parse_records(RECORDS.read_text(encoding="utf-8"))
        cls.readme = README.read_text(encoding="utf-8")
        cls.summary = json.loads(SUMMARY.read_text(encoding="utf-8"))

    def test_monitor_has_ten_checks(self):
        self.assertEqual(len(self.checks), 10)

    def test_records_are_complete_and_consistent(self):
        self.assertEqual(record_problems(self.records, self.probe, self.checks), [])

    def test_records_match_the_repository(self):
        self.assertEqual(repository_problems(self.records, self.summary), [])

    def test_readme_table_matches_the_records(self):
        self.assertEqual(readme_problems(self.readme, self.records), [])

    def test_four_outcomes_are_kept_apart(self):
        kinds = {r["case"]: r["classification"].split(":")[0] for r in self.records[1:]}
        self.assertEqual(kinds, {
            "nil_with_proof": "invariant-preserving survivor",
            "precommit_with_proof": "invariant-preserving survivor",
            "precommit_unlock_mismatch": "behaviourally redundant within the explored configuration",
            "nothing_to_release": "behaviourally redundant within the explored configuration",
        })


class NegativeControls(unittest.TestCase):
    """Each check reports a seeded discrepancy (failing first)."""

    @classmethod
    def setUpClass(cls):
        Committed.setUpClass.__func__(cls)

    def seeded(self, case: str, field: str, value):
        records = copy.deepcopy(self.records)
        target = next(r for r in records if r["case"] == case)
        if value is KeyError:
            del target[field]
        else:
            target[field] = value
        return records

    def test_a_missing_required_field_is_reported(self):
        for field in REQUIRED_CASE_FIELDS:
            with self.subTest(field=field):
                records = self.seeded("nil_with_proof", field, KeyError)
                self.assertTrue(record_problems(records, self.probe, self.checks))

    def test_a_wrong_derived_field_is_reported(self):
        for field, value in (("baseline_distinct_states", 1), ("distinct_state_delta", 0),
                             ("guard_trigger_count", 0), ("transitions_enabled_by_removal", 0),
                             ("python_optimize", 1), ("exit", 1), ("violations", ["ALPHA"]),
                             ("queue_exhausted", False)):
            with self.subTest(field=field):
                records = self.seeded("nil_with_proof", field, value)
                self.assertTrue(record_problems(records, self.probe, self.checks))

    def test_a_wrong_classification_is_reported(self):
        records = self.seeded("nothing_to_release", "classification",
                              "invariant-preserving survivor: behaviour changes, the checks still hold")
        self.assertTrue(record_problems(records, self.probe, self.checks))

    def test_an_eleventh_check_is_reported(self):
        self.assertTrue(record_problems(self.records, self.probe, [*self.checks, "CANONICAL"]))

    def test_a_stale_monitor_hash_is_reported(self):
        records = self.seeded("control", "monitor_sha256",
                              {**self.records[0]["monitor_sha256"], "search.py": "0" * 64})
        self.assertTrue(repository_problems(records, self.summary))

    def test_a_stale_copy_hash_is_reported(self):
        records = self.seeded("control", "copy_sha256", "0" * 64)
        self.assertTrue(repository_problems(records, self.summary))

    def test_a_changed_readme_cell_is_reported(self):
        for old, new in (("| 124,896 | 124,896 | 0 |", "| 124,896 | 124,895 | 1 |"),
                         ("+14,811,984", "+14,811,985"),
                         ("| 1866 s |", "| 1867 s |"),
                         ("`f5a524a5df69` | behaviourally redundant", "`f5a524a5df69` | invariant-preserving survivor")):
            with self.subTest(old=old):
                self.assertEqual(self.readme.count(old), 1, old)
                self.assertTrue(readme_problems(self.readme.replace(old, new), self.records))

    def test_a_missing_readme_row_is_reported(self):
        line = next(l for l in self.readme.splitlines() if l.startswith("| NOTHING_TO_RELEASE |"))
        self.assertTrue(readme_problems(self.readme.replace(line + "\n", ""), self.records))

    def test_a_changed_quoted_monitor_hash_is_reported(self):
        prefix = self.records[0]["monitor_sha256"]["receipts.py"][:12]
        self.assertTrue(readme_problems(self.readme.replace(prefix, "0" * 12), self.records))


if __name__ == "__main__":
    if sys.flags.optimize:
        raise SystemExit("run without -O: the probe's classify() and these checks must not be stripped")
    unittest.main()
