# TLC harness for `woven_p2_corrected`

Model-checking harness for `../woven_p2_corrected/WovenP2_Corrected.tla` (the minimal spec).
Every run uses 4 Warp × 4 Weft validators and `Values = {v1, v2}`.

```sh
formal/tlc/run.sh MC_Lean.tla cfg/regimes/Lean_R1_m1.cfg
```

`run.sh` downloads tla2tools v1.7.4 (sha256-checked) into `.tools/` and runs TLC with `-workers auto`.

## Why the reductions

In the original spec, Byzantine processes add messages one at a time, in any order. The reachable Byzantine message subsets (up to 2³⁶) make full regimes intractable.

| Module | Reduction | Direction | Validated by |
|--------|-----------|-----------|--------------|
| `MC_MaxAdversary` | All Byzantine prevotes and precommits (every round and value) exist at Init. Only honest actions follow. | Exact for honest behaviour | Honest-projection equality of full dumps (`project_dump.py`). Sets B, D and E are equal; B is 222,752 original states vs 4,985 reduced, with the same 4,985 projections. Crosscheck C (2 Byzantine on Warp) is safe in both models. |
| `MC_MaxAdvSym` | The above plus symmetry over correct/faulty sets per axis and over Values | Exact (symmetric invariants) | S_B is safe; Regime 3 is still violated |
| `MC_NoDecide` | Drops Decide and checks `NoConflictingPrecommitQC` instead (no two precommit QCs for different values). This implies Agreement. | Over-approximation: proves only | N_B is safe; Regime 3 is still violated |
| `MC_Lean` | Also drops honest Nil votes and the Prevoted/decided guard on Precommit | Over-approximation: proves only | L_B is safe; Regime 3 is still violated |

The max-adversary reduction is sound because:
- all guards are monotone in the message sets;
- the invariants either don't read Byzantine messages or can only become false as messages are added.

Do not use `VIEW` on the original model to compare state counts. It merges states and undercounts: 399 states vs 963.

## Results

Regime tolerances: FW = FE = 1, so the quorum is 3 per axis.

| Regime | FaultyW / FaultyE | Model | MaxRound | Result |
|--------|-------------------|-------|----------|--------|
| 1 | {w1} / {e1} | Lean | 0 | Safe. Complete: 299 states. |
| 1 | {w1} / {e1} | Lean | 1 | Safe. Complete: 781,848 states, depth 31. |
| 1 | {w1} / {e1} | Lean | 2 | No violation in 30 min. Incomplete: 3.0M states, 1.5M still queued. |
| 1 | {w1} / {e1} | MaxAdv (full, with Decide) | 2 | `-simulate -depth 120`: 11.9M states, no violation |
| 2 | {w1, w2} / {e1} | Lean | 0 | Safe. Complete: 199 states. |
| 2 | {w1, w2} / {e1} | Lean | 1 | Safe. Complete: 235,128 states, depth 26. |
| 2 | {w1, w2} / {e1} | Lean | 2 | No violation in 30 min. Incomplete: 3.5M states, 1.5M still queued. |
| 2 | {w1, w2} / {e1} | MaxAdv (full) | 2 | `-simulate -depth 120`: 11.2M states, no violation |
| 3 | {w1, w2} / {e1, e2} | MaxAdv, Sym, NoDecide and Lean | 2 | **Agreement violated** (11-step trace) |

Regime 3 trace:
1. Honest prevotes split between v1 and v2.
2. The two Byzantine nodes per axis vote for both values, which completes a prevote QC and then a precommit QC for each value.
3. `w3` decides v1 and `w4` decides v2.

These results match the corrected README: Regimes 1 and 2 are safe (exhaustively proven for MaxRound ≤ 1), and Regime 3 can fork.

Regime 2 is safe even though FaultyW = 2 > FW. Every woven QC also needs 3 of the 4 Weft nodes, and Weft has only one fault. Two Weft QCs for different values must share at least 2 Weft nodes, so at least one honest Weft node is in both. An honest node votes at most once per round, so conflicting QCs cannot form in the same round. Across rounds, the lock rule carries this through.

## Zip spec (`../formal_p2_corrected/WovenP2_Core.tla`)

| Config | Result |
|--------|--------|
| `p2_1x1_crash` | Safe. Complete: 1,061,028 states. |
| `p2_1x1_unsafe` | `Inv` violated. This is the expected negative control (`UNSAFE_UNLOCK`). |
| `p2_4x4_2byz_dump` | `Inv` violated. 2 Byzantine per axis is beyond the bound. |
| `p2_4x4_1each_r0` | Safe. Complete: 40,191,200 states, depth 27, 18 min. Fingerprint-collision probability 5.8×10⁻⁵. |

## Withdrawal as a decided value (`../formal_p2_corrected/WovenP2_Unask.tla`)

```sh
formal/tlc/run_core.sh WovenP2_Unask.tla unask_4x1_either.cfg
```

The module extends the canonical spec with a withdrawal value Mu. An honest validator may vote for Mu, even against its own lock, when every earlier round is certified failed by Nil precommits. `CERT_MODE` selects the certificate: a Nil quorum on `either` axis, on `both` axes, or `none` (negative control). The lemmas, the reason for each choice and what the results mean are in `docs/research/rule-of-five-and-unasking.md`, section 8.

Every run: two rounds, `MU_MIN_ROUND = 1`, the whole Byzantine ballot present from the first state, every Byzantine validator counted as a Nil precommitter, honest validators symmetric per axis, no crash or resume. Safety only. The search constraints on two configs prune behaviours, so a violation found under them is real.

| Config | Validators and Byzantine set | Certificate | Result |
|--------|------------------------------|-------------|--------|
| `unask_4x1_either.cfg` | 4 Warp + 1 Weft, {w4}: both axes within bound | either axis | Safe. Complete: 850,094 distinct states, depth 25. |
| `unask_4x1_both.cfg` | same | both axes | Safe. Complete: 570,582 distinct states, depth 25. |
| `unask_4x1_none.cfg` | same | none | Violated: `Inv_QuorumBarrier` (part of `UnaskSafety`), 13-state trace. |
| `unask_4x1_none_agreement.cfg` | same | none | `Inv_Agreement` violated, 18-state trace: w1 decides the question, w2 decides Mu. |
| `unask_4x1_r2_either.cfg` | 4 Warp + 1 Weft, {w3, w4}: Warp over its bound, Weft within | either axis | Violated: `Inv_QuorumBarrier`, 11-state trace. |
| `unask_4x1_r2_either_agreement.cfg` | same | either axis | `Inv_Agreement` violated, 15-state trace. |
| `unask_4x1_r2_both.cfg` | same | both axes | Safe. Complete: 68,289 distinct states, depth 19. |
| `unask_4x4_either.cfg` | 4 Warp + 4 Weft, {w4, e4}: both axes within bound | either axis | No violation in 25 min; **not complete**: 9,115,214 distinct states, depth 17, 4.1 million still queued (2 workers; re-running). |
| `unask_4x4_both.cfg` | same | both axes | No violation in 15 min; **not complete**: 5,352,827 distinct states, depth 16 (2 workers; re-running). |
| `unask_4x4_none_agreement.cfg` | same | none | `Inv_Agreement` violated, 23-state trace: w1 decides the question, w2 decides Mu. Found with the search constraint `NoHonestNil`. |
| `unask_4x4_r2_either_agreement.cfg` | 4 Warp + 4 Weft, {w3, w4, e4}: Warp over its bound, Weft within | either axis | `Inv_Agreement` violated, 20-state trace. Found with the search constraint `NoHonestNilPrevote`. |
| `unask_4x4_r2_both.cfg` | same | both axes | Running. |

So a Nil quorum on one axis is enough only while both axes are within their fault bounds; with Warp over its bound it lets one validator decide the question and another decide Mu. A Nil quorum on both axes stays safe there. Neither full-size safe result is complete.

## A cap each validator applies alone (`../formal_p2_corrected/WovenP2_LocalCap.tla`)

"A validator that has itself left K rounds without deciding records the withdrawal on its own." No validator is faulty in these configs.

| Config | Validators | Rule | Result |
|--------|-----------|------|--------|
| `localcap_1x1_K1.cfg` | 1 Warp + 1 Weft | cap of 1 | `Inv_Agreement` violated, 8-state trace. |
| `localcap_1x1_K5.cfg` | same | cap of 5 | `Inv_Agreement` violated, 12-state trace. |
| `localcap_1x1_K1_guard.cfg` | same | cap of 1, only if not locked | Safe. Complete: 169,177 distinct states, depth 19. |
| `localcap_4x1_K1_guard.cfg` | 4 Warp + 1 Weft | cap of 1, only if not locked | `Inv_Agreement` violated, 12-state trace. |

## Which corrected spec is canonical

Use `formal_p2_corrected/WovenP2_Core.tla` as the canonical spec. It models:
- step discipline;
- a precommit that requires the node's own prevote to be Nil or v;
- the unlock flag;
- crash/resume;
- `rMaxSigned`.

`WovenP2_Corrected.tla` is a minimal rewrite. In it an honest node may precommit v after prevoting w, so it over-approximates honest behaviour. No refinement mapping between the two specs has been checked. Its safety results are supporting evidence for the canonical spec, not proof, and it serves as a simplified cross-check.

`check_corrected.py` replays one hand-picked trace per regime. It is not a safety proof.
