# Change 37: one deadline per witness round, and an elapsed-time quiet period (2026-11-27)

This is a fix to change 36, decided by the owner, while O5.1 stays on hold. It was found by
`formal/witness_fence/WitnessRecoveryTime.tla` (config `rt_adv_spread4`, recovery off).

- Code: `verification/run_p5_multiheight_testnet.py`, change 37 in its header.
- Tests: `verification/test_p5_round_deadline.py`, which runs in CI.
- Maths: §5.10a.

## What was wrong

- **Rounds had no overall deadline.** `_rpc_all` gave each exchange its own 1.5 s deadline from
  its own launch, and took the round's deadline only after the loop that launched them. A
  process pause inside that loop therefore spread one round's counted receipts without bound.
- **That broke change 36's quiet period.** The quiet period then no longer separated a
  re-enrolled witness's old-generation receipts from the ones it gives once seeded.
- **The quiet period read wall time.** A forward clock step shortened it.

## What changed

- **One round deadline.**
  - A round has one absolute deadline: one exchange deadline plus 1 s (2.5 s), on
    `round_clock()` (`CLOCK_BOOTTIME`), set before its first exchange is dispatched.
  - Nothing is dispatched after the deadline, and each exchange ends at it at the latest.
  - A reply read after the deadline is no reply.
  - A round that runs out backs nothing, and the journalled request stays pending.
- **An elapsed-time quiet period.**
  - It runs on the witness's `time.monotonic()` from the start of its process.
  - It starts again in full at every process start, until it has once run its whole length.
    The anchor then records that (`quiet_done`).
- **One window per start-up check.** The start-up check counts answers from several rounds
  (first query, seeding, re-query, change-35 repair), so it is one decision with its own window,
  4.0 s. Every round and exchange inside it ends by then. The contract review of the first commit
  of this change (`f381271`) found the gap: with only each round bounded, a pause between the
  first query and the repair let a start count an answer from before a re-enrolment and a receipt
  from after the seeding.
- **A checked bound.** `check_timing_bounds` checks `window · (1 + 0.001) < quiet · (1 − 0.001)`
  for the round (2.5 s) and the decision (4.0 s), at import and at every use.

## Clocks

| Clock | Used for | Steps | Slew | Suspend | Reboot |
|---|---|---|---|---|---|
| `CLOCK_BOOTTIME` (`round_clock`; `time.monotonic` where absent) | a signer's round deadline | never | NTP, ≤ 500 ppm | keeps counting, so the deadline comes no later in real time | n/a (one round) |
| `CLOCK_MONOTONIC` (`time.monotonic`) | a witness's quiet period | never | NTP, ≤ 500 ppm | stops, so the period only grows in real time | restarts; the whole period begins again at every process start |

`CLOCK_RATE_ERROR = 0.001` is twice NTP's maximum slew; rate error beyond it is outside the bound.

**The fallback round clock (owner's review of `9a4fed9`).**
- `probe_round_clock` picks `CLOCK_BOOTTIME` only if the OS has it and reading it works.
  Otherwise it picks `time.monotonic()`, which may stop during a suspend: CPython has
  `CLOCK_BOOTTIME` only on Linux, and an old kernel can fail to read it.
- A client with any anchored endpoint, a mixed set included, refuses to run without the
  suspend-aware clock. An unanchored set keeps the fallback.
- Not established: a hypervisor pause (whether the guest's `CLOCK_BOOTTIME` counts it).

## Evidence

| File | What it shows |
|---|---|
| `test_p5_round_deadline.before.out` | The test file (12 tests) on the runner of `75d3d40`: `FAILED (failures=12)`. A paused round and a late reply are backed. A restarted witness and a stepped clock end the quiet period at once. Both copies are backed at height 0, seq 3: `c1` for J (round 1) and `c2` for K (round 2). The constants do not exist. |
| `test_p5_round_deadline.after.out` | The same file on change 37: `OK`, 12 tests. |
| `followup.before.out`, `followup.after.out` | The follow-up of the owner's review of `9a4fed9`. The test file (16 tests) on the runner of `9a4fed9` gives `FAILED (failures=5)`: the probe does not exist, an all-anchored and a mixed set are each accepted with a fallback round clock, and a start and a final mismatch decided after the window are returned as such. The same file on the follow-up gives `OK`. |
| `startup_window.f381271.out` | `StartupWindowTest` on the runner of `f381271` (each round bounded, the start-up check not): it fails with `c1 started on J ... while K is backed: a conflicting start`. |
| `guard_mutations.py`, `guard_mutations.out` | Each of the nine guards is removed in turn from a temporary copy of the runner, and its aimed test fails: 9 of 9 caught. Two were added in the follow-up: the anchored-mode clock refusal, and the start-up window checked before returning. Where a removed guard is covered by another (sending nothing after the deadline, against the in-thread discard), the overlap shows in the log. |
| `regression/status.txt` and the logs beside it | On change 37 (runner sha256 prefix in `status.txt`): every P5 suite, the limits probe, the cluster crash probe, campaigns C1 to C4, and the 826-case crash matrix with registration, unanchored and anchored. |

Reproduce from the repository root:

```sh
git show 75d3d40:verification/run_p5_multiheight_testnet.py > "$TMPDIR/old/run_p5_multiheight_testnet.py"
cp verification/test_p5_round_deadline.py "$TMPDIR/old/"
python3 -I "$TMPDIR/old/test_p5_round_deadline.py"        # 8 failures
python3 -I verification/test_p5_round_deadline.py           # OK
```

## How the tests pause and delay

- **Pausing dispatch.** A round's dispatch loop is paused by a stand-in for `threading.Thread`.
  It waits in `start()` on the round's owner thread, before a chosen exchange thread is launched.
  This is the pause the model found: the process stops between two launches.
- **Delaying a reply.** A late reply comes from a stand-in for the witness, presenting the
  witness's own certificate. It forwards the request at once, so the witness applies it, and
  holds only the reply.

## Not covered

- The model (`WitnessRecoveryTime.tla`) treats the start-up check as one atomic step, so the
  start-up window is tested on real processes, not model-checked.

- A pause of the whole witness host, as opposed to the signer.
- The clocks' real rate error on a given host; `CLOCK_RATE_ERROR` is an assumption.
- O5.1: it is on hold. Its oracle fixture was regenerated for change 37
  (`../recovery-o5-1/oracle.patch`).
