# Evidence for change 36, the witness anchor (open item O5), 2026-11-26

Code: `verification/run_p5_multiheight_testnet.py` (change 36). Tests:
`verification/test_p5_witness_anchor.py`. Model: `formal/witness_fence/WitnessAnchor.tla` (its
README has the TLC results). Design: `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`.

| File | What it shows |
|---|---|
| `test_p5_witness_anchor.before.out` | The anchor test file on a clean copy of 5c3fb93 (before change 36): `FAILED (failures=1, skipped=42)`. The sentinel fails and the rest skip: there is no anchor to test |
| `regression/` | Every existing P5 suite on change 36, unanchored witnesses, before the review's last code change (`answer_matches` gated on protocol 3, which only narrows anchored behaviour): all pass with their earlier counts. `status.txt` has the exit codes. The crash matrix with registration was run after that change |
| `anchor_cost.py`, `anchor_cost.out` | Time per signed operation (a witness ADVANCE backed by three receipts) with four real witness processes, unanchored against anchored, arms alternated, on this one machine |

Not here: a crash matrix with anchored witnesses, SIGKILL of a witness between intent, anchor and
row (unit-tested instead), and any measurement on a real TPM or HSM.
