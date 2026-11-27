# Evidence for change 36, the witness anchor (open item O5), 2026-11-26

Code: `verification/run_p5_multiheight_testnet.py` (change 36). Tests:
`verification/test_p5_witness_anchor.py`. Model: `formal/witness_fence/WitnessAnchor.tla` (its
README has the TLC results). Design: `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`.

| File | What it shows |
|---|---|
| `test_p5_witness_anchor.before.out` | The anchor test file on a clean copy of 5c3fb93 (before change 36): `FAILED (failures=1, skipped=42)`. The sentinel fails and the rest skip: there is no anchor to test |
| `regression/` | On the final code of change 36: the anchor suite, every existing P5 suite (with their earlier counts), campaigns C1 to C4, and the crash matrix with registration (826 cases, 0 anomalies, 42 exact-target waits, as on change 35). `status.txt` has the exit codes and times |
| `anchor_cost.py`, `anchor_cost.out` | Time per signed operation (a witness ADVANCE backed by three receipts) with four real witness processes, unanchored against anchored, arms alternated, on this one machine: median 8.1 ms against 11.5 ms, +3.4 ms |

Not here: a crash matrix with anchored witnesses (since 2026-11-27 in `../recovery-o5-1/`: 826 cases, 0
anomalies, the same 42 exact-target waits), SIGKILL of a witness between intent, anchor and
row (unit-tested instead), and any measurement on a real TPM or HSM.
