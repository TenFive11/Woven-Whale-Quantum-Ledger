#!/usr/bin/env python3
"""Failing-first run of verification/test_m4_probe_records.py: its three checks applied to older records.

    python3 -I docs/research/m4-effect-signer/records_red.py <verification dir> <records .out> <README.md>

Prints every problem each check reports (records, repository, README), unabridged. records-red.out
is this script applied to `git show 293d55a:` copies of redundant-guards.out and README.md, run
from a temporary directory. Exit 0 when the script ran; the problems are the evidence.
"""
import json
import sys

sys.path.insert(0, sys.argv[1])
import test_m4_probe_records as t  # noqa: E402

probe = t.probe_module()
checks = t.monitor_checks()
with open(sys.argv[2], encoding="utf-8") as handle:
    old = t.parse_records(handle.read())
with open(sys.argv[3], encoding="utf-8") as handle:
    readme = handle.read()
summary = json.loads(t.SUMMARY.read_text(encoding="utf-8"))
for name, problems in (("records", t.record_problems(old, probe, checks)),
                       ("repository", t.repository_problems(old, summary)),
                       ("readme", t.readme_problems(readme, old))):
    print(f"{name}: {len(problems)} problems")
    for problem in problems:
        print("  ", problem)
