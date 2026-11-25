# Regression on change 35 (O1-32B, exact target), 2026-11-25

Every run used a frozen copy (`git archive`) of commit `812c72d`: `verification/` and this probe
directory as committed there. There is one exception. The crash matrix was run a second time with
the probe of `3a62b8e`, whose `crash_matrix.py` and `crash_driver.py` hashes are in
`crash_matrix_probe.sha256`; the code under test is unchanged. `status.txt` holds the exit codes
and run times.

| File | Command | Result |
|---|---|---|
| `exact_target.out` | `python3 -I verification/test_p5_exact_target.py` | 21 tests OK |
| `liveness.out` | `python3 -I verification/test_p5_liveness.py` | 138 tests OK |
| `registration.out` | `python3 -I verification/test_p5_registration.py` | 12 tests OK |
| `duplicate_signer.out` | `python3 -I verification/test_p5_duplicate_signer.py` | 6 tests OK |
| `p0.out` | `python3 -I verification/test_p0_f1_f2_controls.py` | 14 tests OK |
| `limits.out` | `limits_probe.py verification` | limits shown: none |
| `registration_race.out` | `registration_race_probe.py verification` | stale copy at seq 2 quarantined; "limit not shown". The late registration writes still land (the probe prints the witnesses before and after) |
| `hidden.out` | `python3 -I verification/test_p5_hidden_lock.py` | 15 scenarios OK |
| `cluster.out` | `cluster_crash_at_commit.py verification <tmp> resumed` | the chain reached height 3 on all eight validators |
| `campaigns.out` | `python3 -I verification/run_p5_multiheight_testnet.py` | C1 to C4 PASS; C1 p50 378 ms |
| `crash_matrix_registration.out` | `crash_matrix.py verification <tmp> --jobs 3 --registration` (probe of `3a62b8e`) | **826 cases, 0 anomalies, 42 exact-target waits** |
| `crash_matrix_registration.oldcheck.out` | the same, with the probe of `812c72d` | exit 1, 203 cases flagged: its checks still assumed the start-up repair could only send the recorded state, and that no wait occurs with three witnesses up (below) |
| `fence_search_{1,2,3}.out` | `fence_search.py verification 1000 3000`, `200000 1500 --directed`, `100000 800 --ops 200` (change-35 model) | 5,300 schedules, 0 violations (3,000, 1,500 and 800) |

## The 42 waits

These are the one-fault cost of change 35, which the owner accepted, measured as the ruling asked.
Each one is a case where:

- life 1 was killed after its request reached one or two witnesses;
- life 2 started with one witness down;
- the three witnesses that answered held the recorded state twice and the journalled request once.

The diagnostic shows this in every case (`{R: 2, J: 1}` in `held_targets`). That is 42 of 826 stops
(5.1 %): the same three variants in each of the 14 operation kinds. Those variants are:
- the request reached `wit0`, and `wit3` is down;
- the request reached `wit3`, and `wit0` is down;
- the request reached `wit0` and `wit1`, and `wit0` is down. In each case the next life,
with every witness up, starts and settles the journalled request. Before change 35 these stops
started at once, because the two counts were added together. They are counted, not hidden: an
undecided start without the diagnostic is still an anomaly.

## What changed in the probe, and why

`crash_matrix.py` checked that at start-up only the recorded operation is ever sent again (change
27). Change 35 also allows sending the journalled request itself, exactly, once two witnesses hold
it exactly. The check now allows exactly that and nothing else. On the old check
(`crash_matrix_registration.oldcheck.out`) 203 cases had anomalies of two kinds and no other:
- 161 flagged sends, each of which equals its journal row;
- 42 undecided starts with three witnesses up, which are the 42 waits above.
