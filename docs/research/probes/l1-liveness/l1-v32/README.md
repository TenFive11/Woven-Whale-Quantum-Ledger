# L1 v32: the owner-pasted composed model (V3-T01 to V3-T03)

Research only (L1 runtime HOLD). The model `formal/formal_p2_corrected/L1_V32_Composed.tla` was pasted
by the owner on 2026-12-05 from an external session that staged it and never ran TLC on it
(provenance: `docs/research/external/2026-12-05-dec05-drop/README.md`). It extends the canonical
`WovenP2_Core.tla` (sha256 `59b47c27…`, unchanged). Runs: `nice -n 19 env WORKERS=1 timeout 1800
formal/tlc/run_core.sh <module> ../../docs/research/probes/l1-liveness/l1-v32/<cfg>`, the repository's
pinned TLC, one worker; each log starts with the sha256 of the modules and its config. "No result"
is never a pass.

Common constants: `Weft = {e1}`, `Values = {v1, v2}`, `UNLOCK_ENABLED = TRUE`, `UNSAFE_UNLOCK = FALSE`,
`CRASH_ENABLED = TRUE`, `MaxSkew = 1`, `Fault = "none"`, `Scoped = TRUE`, no symmetry.

## Results

| Config | Warp, Byzantine, DUMP_BYZ, Rounds | Invariant | Distinct states | Depth | TLC time | Result |
|---|---|---|---|---|---|---|
| `v3_t01` | `{w1}`, `{}`, FALSE, `{0,1,2}` | `ComposedSafety` | 38 | 3 | 1 s | **Violated** (exit 12) |
| `v3_t02` | `{w1,w2}`, `{}`, FALSE, `{0,1,2}` | `ComposedSafety` | 66 | 3 | 1 s | **Violated** (exit 12) |
| `v3_t03` | `{w1,w2}`, `{w2}`, TRUE, `{0,1,2}` | `ComposedSafety` | 38 | 3 | 1 s | **Violated** (exit 12) |
| `v3_t01_diag` | as `v3_t01` | `DiagSafety` | 19,442,157 | — | 30 min | **No result** (cap, exit 124); no violation reported |
| `v3_t01_r2_diag` | as `v3_t01`, `Rounds = {0,1}` | `DiagSafety` | 199,700 | 23 | 16 s | No error. Complete |
| `v3_t02_r2_diag` | as `v3_t02`, `Rounds = {0,1}` | `DiagSafety` | 20,742,069 | — | 30 min | **No result** (cap, exit 124); no violation reported |
| `v3_t03_r2_diag` | as `v3_t03`, `Rounds = {0,1}` | `DiagSafety` | 199,700 | 23 | 16 s | No error. Complete |

## What the results mean

1. **The pasted model's `ComposedSafety` fails in every configuration, for one modelling reason.**
   Each trace is: an honest prevote (`CPVNil`), then `CCrash`. `CCrash` sets `step = "PROPOSE"` in the
   same round while the lock stays known, which breaks Core's `Inv_RoundDiscipline` clause for
   `step = "PROPOSE"` (`WovenP2_Core.tla:291-293`). Core's own crash, `CrashToQuarantine` (:199), keeps
   `step` and marks the lock `LockedUnknown`. No double vote follows: a validator in phase D cannot
   vote, and it resumes at `Lower(n) > rMaxSigned[n]`. This is a defect in the model as pasted, not a
   protocol failure, and it needs the model's author or the owner to choose the fix: keep `step` on
   crash, as Core does, or weaken the invariant for crashed validators, as the wrapper below does.
2. **`L1_V32_Diag.tla`** (controller-written, does not edit the pasted module) checks every other
   conjunct of `ComposedSafety` unchanged (Core's agreement, quorum barrier, slot uniqueness, lock
   and decide provenance, and the model's floor, admission, bad-vote and skew invariants) plus round
   discipline in full for active validators. Under it:
   - **Model-checked within completed configurations:** 1 × 1 honest and 2 × 1 with one Byzantine
     Warp validator, two rounds, crash on.
   - **No result:** 1 × 1 at three rounds, and 2 × 1 honest at two rounds, both at the 30-minute
     cap. V3-T01 and V3-T02 as defined (three rounds) are therefore not established.
3. **`v3_t03` adds no adversarial behaviour over `v3_t01`.** With w2 Byzantine, the honest set is
   `{w1, e1}`, as in `v3_t01`; with two Warp validators Core's Warp quorum is 2
   (`qw = |Warp| - (|Warp| - 1) \div 3`, `WovenP2_Core.tla:47-49`), and the dump holds w2's prevotes
   and precommits for every value, so a certificate for a value exists exactly when w1 and e1 voted
   for it, as in `v3_t01`. (Warp exceeds its fault bound, `fw = 0`; Weft is within it, so Core's
   `DisjunctiveFaultBound` holds.) The
   pasted model has no Byzantine step (`CNext` has only honest actions), so the dump is the only
   adversary. The identical counts (199,700) are expected, not a coincidence to explain away. A
   Byzantine configuration that tests something needs a Byzantine validator that is not decisive by
   itself (for example 4 + 1 with one Byzantine Warp validator), which is beyond the 30-minute budget
   here.

## Not done

- The three-round runs at 2 × 1, and any 4 + 1 run.
- A fixed `CCrash`: that changes the pasted model and is left to its author or the owner.
- Symmetry: `RoleAndValueSym` is defined but not used, so the counts above are exact.
