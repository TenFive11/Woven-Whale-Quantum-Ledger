# Probes for the witness-fence limits closed by P5 changes 24 to 27 (2026-11-24 and 25)

Each probe runs against one version of `verification/`, named on the command line, so the same file shows a limit on the code as it was and its absence after. They run this repository's code only.

## The three limits named in the merge review of `b30f8f2`

| File | What it does | Needs | Saved output |
|------|--------------|-------|--------------|
| `limits_probe.py` | Four model witnesses (in-memory databases written by that version's own witness storage function) behind the real signer. (1) Two live copies of one signer at the same state: the original prevotes `V`, the copy tries a Nil prevote in the same round, 60 times. (2a) A request two witnesses recorded and nobody backed, then a restart. (2b) The same with one witness, then another witness down. (3) One witness that takes a second over every request, through the real client's `_rpc_all`. Exits 1 if any of the three limits shows. | Python 3, stdlib | `limits_probe.b30f8f2.out` (exit 1: all three), `limits_probe.after.out` (exit 0) |
| `slow_witness_real.py` | A real validator process alone against four real witness daemons; then one witness's port is answered, over that witness's own TLS certificate, by a thread that reads the request and sends one byte a second. Reports how long each witness request took (`attest_ms` in the validator's status file) in four phases. Exits 1 if a request took 500 ms or more while the witness was slow. | Python 3, stdlib, `openssl` | `slow_witness_real.b30f8f2.out` (exit 1: 1,504 ms a request), `slow_witness_real.after.out` (exit 0: 19 ms on the final code; the 22 ms quoted in the testnet header is the run made when change 26 was written) |

```sh
mkdir -p "$TMPDIR/b30" && git archive b30f8f2 verification | tar -x -C "$TMPDIR/b30"
python3 -I docs/research/probes/fence-limits/limits_probe.py "$TMPDIR/b30/verification"    # exit 1
python3 -I docs/research/probes/fence-limits/limits_probe.py verification                  # exit 0
python3 -I docs/research/probes/fence-limits/slow_witness_real.py "$TMPDIR/b30/verification"   # exit 1
python3 -I docs/research/probes/fence-limits/slow_witness_real.py verification                 # exit 0
```

These probes, the live controls and the real-process scenario are the evidence that each limit fails on `b30f8f2` for its behaviour: most new unit checks fail there on the changed interfaces before they reach it. The first probe on the current code is a CI step (job `p5-testnet`). The restart limit on real processes is a scenario of `verification/test_p5_hidden_lock.py` (two validators killed during a witness outage; its header quotes the failure at `b30f8f2`), and two live copies against four real witness daemons is a control in `verification/test_p0_f1_f2_controls.py`.

## Written during the review of changes 24 to 26

Two reviewers were asked to break those changes. Their tools are kept here; they found the two defects that change 27 and the repair of change 25 fix (header of `verification/run_p5_multiheight_testnet.py`).

| File | What it does | Needs | Saved output |
|------|--------------|-------|--------------|
| `fence_search.py` | A randomized search for a safety break. Four model witnesses and an adversarial network between signer and witness (a request is delivered, delivered with its receipt lost, held and delivered at any later moment, or dropped), up to three live signer processes on copies of one database taken at any moment, stops and restarts at chosen points, and optionally one witness that gives a receipt for everything. Checks on every schedule: every signed slot was backed; one sequence number, one vote; one (height, round, kind), one value; the union of all signed slots is a history one honest signer could have produced; one height, one committed value. `--old` runs it on code from before change 24. Exits 1 on a violation. | Python 3, stdlib | `fence_search.b30f8f2.out` (300 schedules: 6 violations, all "two votes released" for one prevote slot), `fence_search.after.out` (final code: 5,300 schedules in three runs, 0 violations) |
| `crash_driver.py` | One life of a signer against the real witness daemons over pinned mTLS: runs a list of operations and kills itself with SIGKILL at a named point (before the journal is written, inside its transaction, after it, after the request reached chosen witnesses, inside the recording transaction, after it). Used by the two below. | `openssl` | |
| `crash_matrix.py` | 826 cases: 14 operations (Nil and value prevotes, Nil and locking precommits, a vote after a round skip, a prevote with an unlock proof, a re-lock, height advances with and without an epoch change, the first vote of a new height and of a new epoch) times 14 stop points, each with all witnesses up, witness 0 down or witness 3 down at the restart, plus stops during the resume and restarts with two witnesses down. After every life it checks that the signer is not quarantined when three witnesses answer, that a journalled request is resumed and sent unchanged, that the vote recorded has the journalled bytes, that a signature exists only once three witness databases hold the request's digest, and that the signer signs again afterwards. Exits 1 on an anomaly. About 7 minutes with `--jobs 3`. | `openssl` | `crash_matrix.before_change27.out` (20 anomalies, all "quarantined (undecided) with 3 witnesses up": a witness one operation behind and another down), `crash_matrix.after.out` (final code: 0 anomalies; 3 stops listed as WAITED, where a witness holds nothing for the key and another is down, which the rule of change 27 leaves waiting) |
| `cluster_crash_at_commit.py` | All eight validators prevote and precommit a block; two of them are killed with their height advance journalled and two witnesses holding it; the other six stop before they process the commit certificate. All eight are then started as real validator nodes. `resumed` is that case, `recorded` the control in which the two recorded the advance first. Exits 1 unless all eight reach the target height. | `openssl` | `cluster_crash_at_commit.before_repair.out` (the six stay at height 0; 3 of 3 runs), `cluster_crash_at_commit.after.out` (final code: all eight at height 3; 3 of 3 runs, and 1 of 1 pinned to 2 CPUs). The `resumed` case is a CI step: nothing else in CI sees the node repair |

```sh
python3 -I docs/research/probes/fence-limits/fence_search.py "$TMPDIR/b30/verification" 1000 300 --old --quiet   # exit 1
python3 -I docs/research/probes/fence-limits/fence_search.py verification 1000 3000 --quiet                      # exit 0
python3 -I docs/research/probes/fence-limits/crash_matrix.py verification "$TMPDIR/matrix" --jobs 3               # exit 0
python3 -I docs/research/probes/fence-limits/cluster_crash_at_commit.py verification "$TMPDIR/cluster" resumed    # exit 0
```

The "before" outputs of the last two are from the code as it stood after changes 24 to 26 and before change 27 (it was never committed in that form); `crash_matrix.before_change27.out` was produced by the matrix before it knew about the start-up replay of change 27, which is why two more checks appear in the file now. Every `.after.out` file here is the output of the committed scripts on the committed code.

A search that finds nothing is not a proof: the randomized search covers the schedules it drew, with four witnesses in one process.

Times in the saved outputs are from one run on a 4-CPU machine and vary by a few milliseconds from run to run.

## Anchored witnesses and O5.1 recovery (2026-11-27)

`crash_matrix.py` also takes `--anchored`, which makes the four witnesses anchored (change 36, protocol 3). It also takes `--recovery`, which builds every signer's client with O5.1 recovery and needs `--anchored`.

With `--recovery`, an exact-target wait of the recovery pattern is an anomaly, and a start through the recovery is counted and listed as `RECOVERY_RESUMED`. Code without O5.1 is refused before any case runs. `crash_driver.py` passes `recovery` to the client and logs the signer's `recovery_resumed_diagnostic`.

It also takes `--controlled`. With it, every ADVANCE outside a crash point is sent to every witness it is addressed to, one after the other, and each reply is awaited, so no witness lags through a busy skip or a late reply. QUERY, seeding and RECOVER rounds keep the runner's own path, which in anchored mode already waits for every witness asked. And it takes `--stops-from <log>`, which runs only the cases named in that log's `EXACT-TARGET WAIT` lines. Every run prints a tally of how each case's second life came up (`SHAPE` lines), just before its `SUMMARY` line.

Results are in `../recovery-o5-1/`.
