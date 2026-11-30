# O5.1 pending-operation recovery: evidence (2026-11-26 and 27)

O5.1 is at design and model only: there is no implementation in `verification/`.

- Design: `docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md`. Its section "The interface
  the regression tests fix" names everything the tests use.
- Model: `formal/witness_fence/WitnessRecovery.tla`, with its README's "Recovery" section.
- Maths: §5.11.

## The 42 waits (2026-11-26)

| File | What it shows |
|---|---|
| `wait_pattern_check.py` | Reads a crash-matrix log and checks every `EXACT-TARGET WAIT` against the recovery pattern (`R` twice, `J` once and ahead, one silent). |
| `wait_pattern_check.out`, `.change35.out`, `.selftest.out` | 42 of 42 in the change-36 and change-35 logs; the self-test. |

## Regression tests written before the code (2026-11-27)

`verification/test_p5_recovery_o5_1.py` has 32 tests on four real anchored witness processes. It is
not in CI: it fails on the current code by design, until O5.1 is promoted.

| File | What it shows |
|---|---|
| `test_p5_recovery_o5_1.change36.out` | On the committed runner (change 36, 064ace2): `FAILED (failures=32)`. `test_r_r_j_with_d_down_recovers_the_exact_j` fails at the recovery step, with the change-35 diagnostic (`R` held by 2, `J` by 1, 1 silent). The other tests stop at the missing interface. |
| `oracle.patch`, `oracle.py` | The test oracle: an implementation of the interface, applied only to a temporary copy of the runner (`python3 -I oracle.py verification <empty dir>`). It is used only to show that the tests pass on a correct implementation and catch the mutations. It is not the implementation and has not been reviewed as one. Regenerated for change 37 (2026-11-27), with the same logic: its RECOVER quiet check uses the witness's `QuietPeriod`, and the witness checks the recovery challenge's TTL with `check_timing_bounds` at start-up. |
| `test_p5_recovery_o5_1.oracle.out` | On the oracle: 32 of 32 pass, including the mutation controls. |
| `test_p5_recovery_o5_1.change37.out`, `.oracle.change37.out`, `mutations.change37.out` | The same after change 37. The runner (no O5.1) gives `FAILED (failures=32)`. The regenerated oracle gives `OK`, 32 tests, and every mutation is caught again. Since the oracle now checks the challenge's TTL against the quiet period at start-up, a 3600 s TTL is refused before any test runs (`timing bound violated`). So the TTL mutation also removes that check, to show the cross-generation test catches the behaviour itself. Change 37's start-up window also stops the client from sending the delayed request at all, which the cross-generation tests now assert. They then deliver it past the client's deadline, as a network delivers a request already on the wire, to test the recipient's own checks. |
| `mutation_report.py`, `mutations.out` | Why each mutated target fails (`python3 -I mutation_report.py . <oracle dir> <empty dir>`). With no recipient check, A gives a receipt for `J` while holding another state. With a start on two receipts, the signer starts on two receipts. With a challenge TTL of 3600 s, B takes the delayed request when its view lags the roster act. |
| `crash_matrix_anchored.off.out` | `crash_matrix.py --registration --anchored` on change 36: 826 cases, 0 anomalies, 42 exact-target waits. These are the same 42 stops as the unanchored change-36 run (`../witness-anchor/regression/`), and `wait_pattern_check.py` matches all 42. |
| `crash_matrix_recovery_refused.out` | `--recovery` on change 36 is refused before any case runs, and so is `--recovery` without `--anchored` (exit 2). |
| `crash_matrix_anchored.on.oracle.out`, `.run2.out` | `--registration --anchored --recovery` on the oracle, run twice. Each run: 826 cases, 0 anomalies, **41 resumed by recovery** and 1 exact-target wait. In both runs, every stop that reached the `R, R, J, silent` pattern resumed the same `J` (any that waited would be an anomaly). The one wait per run (a different stop each time) had the other change-35 shape, `R, J, older, silent`, which O5.1 excludes. `life1_replies.out` shows why. In the run where a stop waited, the same witness (`wit3`) gave no receipt for the requests at heights 1 and 2 in life 1, so it held an older state at the restart. In the off run both stops formed `R, R, J` and waited because recovery was off. Across the four recovery-on rows, a stop waited (with the `R, J, older` shape) only when one witness missed both of those requests and that witness was not the one down in life 2: in run 2, `third_height_no_votes/wit01/dead0` resumed although `wit1` missed both, because `wit1` was the witness down. The log does not record why a receipt was missing: a change-26 busy skip or a late reply are the likely causes under `--jobs 3`, but this is not shown. So the literal target, all 42 stops resuming, is not met: which stops form the pattern depends on timing. |
| `life1_replies.py`, `life1_replies.out` | For the two stops that waited, life 1's receipts per request and life 2's outcome, in the off run and both on runs (read from each run's `results.json`, which is not committed; the command is in the file). |
| `replay42_controlled.off.out`, `.off.run2.out` | **Acceptance replay** (owner's revised criterion), change 36, recovery off. The 42 baseline stops (`--stops-from crash_matrix_anchored.off.out`) are replayed with controlled delivery (`--controlled`): every ADVANCE outside a crash point is sent to every witness it is addressed to, in turn, and each reply is awaited. QUERY and RECOVER keep the runner's path, which in anchored mode waits for every witness asked. Both runs: 42 cases, 0 anomalies, and all 42 form `R, R, J, silent` and wait. |
| `replay42_controlled.on.oracle.out`, `.run2.out` | The same replay on the oracle, recovery on. Both runs: 42 cases, 0 anomalies, **42 of 42 resumed by recovery**. The matrix's checks confirm that each one resumed the journal row unchanged, with the fourth witness down, and settled the journalled vote bytes. |
| `crash_matrix_anchored.off.shapes.out`, `crash_matrix_anchored.on.oracle.run3.out` | Load matrices (826 cases) with the life-2 shape tally (`SHAPE` lines), recovery off on change 36 and on on the oracle; 0 anomalies in both. Off: 613 started, 143 started after a start-up repair, 42 `R, R, J, silent` waits, and 28 waits with two witnesses down (14 `J, J`, 14 `R, R`). These 28 are the matrix's planned two-down lives, expected to wait. On: 614, 142, **42 resumed by recovery**, and the same 28. This third load run resumed all 42; the first two resumed 41. |
| `crash_matrix_s0791_repeat.out` | One of those stops (`third_height_no_votes/wit01/dead0`) run alone five times with recovery on: resumed by recovery 5 of 5 times. |
| `wait_pattern_check.anchored.out` | `wait_pattern_check.py` on the anchored off run: 42 of 42 match. |

To reproduce (Python 3, stdlib, `openssl`, `patch`), from the repository root:

```sh
python3 -I verification/test_p5_recovery_o5_1.py                         # change 36: 32 failures
python3 -I docs/research/probes/recovery-o5-1/oracle.py verification "$TMPDIR/orc"
O51_MODULE_DIR="$TMPDIR/orc" python3 -I verification/test_p5_recovery_o5_1.py   # oracle: OK
python3 -I docs/research/probes/fence-limits/crash_matrix.py verification "$TMPDIR/m1" --jobs 3 --registration --anchored
python3 -I docs/research/probes/fence-limits/crash_matrix.py "$TMPDIR/orc" "$TMPDIR/m2" --jobs 3 --registration --anchored --recovery
```

## The availability criterion (owner's decision, 2026-11-27)

- **Live load runs.** Reported as 41 resumes at the 42 baseline stops, with one stop in each run
  forming the excluded `R, J, older, silent` shape (runs 1 and 2). Run 3, with the shape tally,
  happened to resume all 42.
- **Acceptance.** The controlled replay of the 42 baseline stops: every eligible case
  (`R, R, J, silent`) must resume the same `J` while the fourth witness stays down. On the oracle
  this holds, 42 of 42, in two runs.
- **Load matrix.** It counts the observed shapes, and its requirement is zero new anomalies.

## What the tests found

A delayed `RECOVER` that reaches `B` after `A` has been re-enrolled is refused by two checks,
which overlap:

1. the challenge has expired, because it outlived the 5 s quiet period;
2. once the roster act has reached `B`, `A`'s answer in the authorisation names a retired
   generation.

While `B`'s view still lags the roster act, only the expiry stands. Without it, the first copy
**starts** on receipts from `A`'s retired generation, `B` and the liar `C`, while the second copy's
`K` is backed by the new `A`, the liar `C` and `D`. It then signs nothing: `settle_pending` sends
`J` again, the new `A` and `D` refuse it as a conflict, and change 34 halts the copy.

The promotion argument therefore has to cover start-level conflicts (`NoConflictBacked`), not
only conflicting signatures.

## Not covered

- An implementation (the oracle is not one).
- A liar at `A`, `B` or `D` across a re-enrolment, and two re-enrolments.
- Clock skew between witnesses.
- A model check of the cross-generation bound (the promotion gate).
