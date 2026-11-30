# Regression on change 32 (2026-11-25)

These are the full P5 regression outputs on the code of commit `460fa9b`. Two edits came after
the run: the module header's change-32 paragraph, and the testnet docstring. Both are
docstrings only. The code of `verify_continuity` (change 32), the edited tests and the fake are
as committed.

| File | Command | Result |
|---|---|---|
| `liveness.out` | `python3 -I verification/test_p5_liveness.py` | 138 tests OK |
| `p0.out` | `python3 -I verification/test_p0_f1_f2_controls.py` | 14 tests OK |
| `limits.out` | `python3 -I docs/research/probes/fence-limits/limits_probe.py verification` | limits shown: none |
| `hidden.out` | `python3 -I verification/test_p5_hidden_lock.py` | 15 scenarios OK, including the kill-and-restart scenarios that go through `verify_continuity` |
| `cluster.out` | `cluster_crash_at_commit.py verification <tmp> resumed` | the chain reached height 3 on all eight validators |
| `campaigns.out` | `python3 -I verification/run_p5_multiheight_testnet.py` | C1 to C4 PASS |
| `crash_matrix_registration.out` | `crash_matrix.py verification <tmp> --jobs 3 --registration` | 826 cases, 0 anomalies, 0 waits |

`status.txt` holds the exit codes and run times.
