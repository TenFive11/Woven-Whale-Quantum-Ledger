# Failing-first checks of the offline package: the recorded runs

`run.sh <repository>` runs each of the six failing-first checks the way `verify.sh` does: a
clone at the commit before the change, with the test file of a616149 copied in, from a
temporary directory, with `python3 -I` or `node --test --test-reporter=tap`. Its output, here,
is what `scripts/package/failing-first.json` records (Python 3.13.18, Node 22.23.5):

| Log | Result | Against the change's own before-log |
|---|---|---|
| `registration.e7e881d.out` | Ran 12, `FAILED (failures=1, skipped=9)`: the sentinel | No before-log was recorded; this is the first record |
| `exact_target.ebc0016.out` | Ran 22, `FAILED (failures=11, errors=2)` | `exact-target/test_p5_exact_target.before.out`: Ran 21, failures=10, errors=2. One later test also fails here. The two errors, in both logs, are the change's missing interface (`AttributeError`: no `ExactTargetWait`; a `TypeError` on its absent result) |
| `harness_map.913f8ec.out` | tests 7, pass 2, fail 5 (3 assertion, 2 `ENOENT` on the absent `.claude/harness-map.json`) | `harness-map/before.out`: the same five harness-map tests |
| `witness_anchor.5c3fb93.out` | Ran 43, `FAILED (failures=1, skipped=42)` | Identical |
| `round_deadline.75d3d40.out` | Ran 16, `FAILED (failures=17)` | `round-deadline/test_p5_round_deadline.before.out`: Ran 12, failures=12; the follow-up's 4 tests add 5 failures (two subtests) |
| `round_deadline.9a4fed9.out` | Ran 16, `FAILED (failures=5)` | `round-deadline/followup.before.out`: identical |

The exact-target errors are the one place where an expected failure is an error rather than an
assertion: they are listed by test and exception type, and `failing-first.mjs` refuses any
signature that lists an import, dependency or infrastructure exception.
