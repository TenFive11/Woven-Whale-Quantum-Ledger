# formal/research_rof5_mu5: two supplied sketches, checked and corrected

Research models for the ROF-5 / MU-5 material of 2026-11-24. **Not the canonical spec and not a refinement of it.** The canonical spec is `../formal_p2_corrected/WovenP2_Core.tla`; withdrawal in consensus is modelled there, in `WovenP2_Unask.tla`, with results in `../tlc/README.md`. What the runs below mean is in `docs/research/rof5-mu5-assessment.md`.

| File | What it is |
|------|------------|
| `supplied/WeaveUnAsk.tla`, `supplied/WovenP2_Mu5_Spec.tla` | The two modules as pasted with the material, verbatim below a header added on 2026-11-25 that marks them superseded and found unsound as written and names the corrected models. Not deleted. Neither can be checked as written. |
| `WeaveUnAskAscii.tla` | `supplied/WeaveUnAsk.tla` with its five Unicode operators written in ASCII; nothing else changed. |
| `WeaveUnAskOrder.tla` | The same with one conjunct of `RuleOfFive` moved up so that TLC can evaluate the action. The meaning is unchanged. |
| `WeaveUnAskProbes.tla` | Extends `WeaveUnAskOrder` with properties the sketch's own text asks for, and with its own `MonotonicFinalized` as a temporal property. |
| `WeaveUnAskFixed.tla` | **The corrected ask/un-ask model.** Its header lists what was wrong. `Mutant` switches in one deliberate fault at a time. |
| `Mu5WithNext.tla` | `supplied/WovenP2_Mu5_Spec.tla` extending `Integers` instead of `Naturals`, with a next-state relation appended (and one em dash in a comment written as a hyphen). |
| `Mu5Fixed.tla` | The same with each `ByzVote` branch leaving the other vote set unchanged, plus `TypeOK`, a `Wedged` predicate and two search bounds. No protocol rule is changed. |
| `cfg/` | One config per run. |
| `run.sh`, `run_all.sh` | Run one config; run all and compare each outcome with the recorded one. |
| `expected_results.txt` | Saved output of `run_all.sh`. |

```sh
formal/tlc/run_core.sh WovenP2_Core.tla p2_1x1_crash.cfg        # once, to fetch the pinned TLC 1.7.4 jar
formal/research_rof5_mu5/run.sh WeaveUnAskFixed.tla cfg/fixed_cap5_1pair.cfg -deadlock
formal/research_rof5_mu5/run_all.sh quick                        # every run under a minute
formal/research_rof5_mu5/run_all.sh                              # all 29
```

## Results

Every run is here. "Holds" means TLC finished the whole state graph of that config without a violation; it says nothing beyond those constants. All runs use `-deadlock` (no deadlock check: several models end in states where nothing more can happen).

| Module | Config | Outcome (TLC 1.7.4) |
|--------|--------|---------------------|
| `supplied/WeaveUnAsk.tla` | `cfg/weave_supplied.cfg` | TLC stops: Lexical error |
| `WeaveUnAskAscii.tla` | `cfg/weave_supplied.cfg` | TLC stops: the identifier status is either undefined or not an operator |
| `WeaveUnAskProbes.tla` | `cfg/weave_own_invariants.cfg` | HOLDS, complete: 1764 distinct states, depth 16 |
| `WeaveUnAskProbes.tla` | `cfg/weave_probe_MonotonicFinalized.cfg` | HOLDS, complete: 1764 distinct states, depth 16 |
| `WeaveUnAskProbes.tla` | `cfg/weave_probe_RuleCanAct.cfg` | Invariant RuleCanAct violated, 8-state trace |
| `WeaveUnAskProbes.tla` | `cfg/weave_probe_FinalizedKeepsFinalStatus.cfg` | Invariant FinalizedKeepsFinalStatus violated, 7-state trace |
| `WeaveUnAskProbes.tla` | `cfg/weave_probe_FinalizedWereAsked.cfg` | Invariant FinalizedWereAsked violated, 5-state trace |
| `WeaveUnAskProbes.tla` | `cfg/weave_probe_SupersededStays.cfg` | Action property SupersededStays violated, 6-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_cap2_2pairs.cfg` | HOLDS, complete: 304653 distinct states, depth 20 |
| `WeaveUnAskFixed.tla` | `cfg/fixed_cap5_1pair.cfg` | HOLDS, complete: 966081 distinct states, depth 23 |
| `WeaveUnAskFixed.tla` | `cfg/fixed_reach_RuleNeverFires.cfg` | Invariant RuleNeverFires violated, 6-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_reach_NeverReframed.cfg` | Invariant NeverReframed violated, 3-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_reach_NeverSuperseded.cfg` | Invariant NeverSuperseded violated, 7-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_mutant_unask_final.cfg` | Invariant FinalOnRecord violated, 5-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_mutant_refinalize.cfg` | Action property FinalIsForever violated, 8-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_mutant_ask_when_closed.cfg` | Action property AskNeedsBudgetAndOpenPair violated, 4-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_mutant_no_cap.cfg` | Action property AskNeedsBudgetAndOpenPair violated, 4-state trace |
| `WeaveUnAskFixed.tla` | `cfg/fixed_mutant_reask.cfg` | Action property MuIsTerminal violated, 4-state trace |
| `supplied/WovenP2_Mu5_Spec.tla` | `cfg/mu5_supplied.cfg` | TLC stops: Couldn't resolve prefix operator symbol |
| `Mu5WithNext.tla` | `cfg/mu5_withnext_1x1_byz.cfg` | TLC stops: The following variable is not assigned: precommits |
| `Mu5Fixed.tla` | `cfg/mu5_1x1_both_safe.cfg` | HOLDS, complete: 632810 distinct states, depth 27 |
| `Mu5Fixed.tla` | `cfg/mu5_1x1_either_safe.cfg` | HOLDS, complete: 1263640 distinct states, depth 27 |
| `Mu5Fixed.tla` | `cfg/mu5_1x1_both_wedge.cfg` | Invariant NotWedged violated, 15-state trace |
| `Mu5Fixed.tla` | `cfg/mu5_1x1_either_wedge.cfg` | Invariant NotWedged violated, 18-state trace |
| `Mu5Fixed.tla` | `cfg/mu5_4x1_in_bound_both_r0.cfg` | HOLDS, complete: 287296 distinct states, depth 21 |
| `Mu5Fixed.tla` | `cfg/mu5_4x1_in_bound_either_r0.cfg` | HOLDS, complete: 3768256 distinct states, depth 21 |
| `Mu5Fixed.tla` | `cfg/mu5_4x1_warp_over_both_r0.cfg` | HOLDS, complete: 336384 distinct states, depth 22 |
| `Mu5Fixed.tla` | `cfg/mu5_4x1_warp_over_either_r0.cfg` | Invariant NoCommitAndMu violated, 17-state trace |
| `Mu5Fixed.tla` | `cfg/mu5_4x1_warp_over_either_r4.cfg` | Invariant NoCommitAndMu violated, 29-state trace |

One more run is not in `run_all.sh`: `cfg/mu5_4x1_warp_over_either_r4.cfg` with the looser bound `VotesOnlyInLastRound` reached 2,294,559 distinct states at depth 20 in 10 minutes without a violation and was stopped. That is not a result; the tighter bound in the table finds the trace at depth 29.

## Scope

- `WeaveUnAskFixed.tla`: questions, one asker, one or two answerers, a cap of 2 or 5. Safety properties and reachability only. No time, so no cooldown; no signatures; no network.
- `Mu5Fixed.tla`: at most 4 Warp + 1 Weft, and with a Byzantine validator only one round, except the bounded search at rounds 0 to 4. Nothing was run at 4 Warp + 4 Weft: with these rules the Byzantine vote space is too large for an exhaustive run here. The module has no proposals, no Nil votes and no rule that releases a lock.
- The three `mu5_4x1_warp_over_*` configs have a single value (`Values = {"A"}`), so `Agreement` cannot fail in them; what holds or is violated there is `NoCommitAndMu`. The other `Mu5Fixed` configs have two values.
- A search bound (`CONSTRAINT`) prunes behaviours, so a violation found under one is a real trace of the model, and "no violation" under one would prove nothing.
