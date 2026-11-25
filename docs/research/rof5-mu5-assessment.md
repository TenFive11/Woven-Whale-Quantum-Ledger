# ROF-5 / MU-5 material of 2026-11-24: what holds

On 2026-11-24 a package and three pasted texts about a Rule of Five, Mu and un-asking were supplied for assessment. This note records what was checked and what each claim is worth. It follows the `ingest-drop` procedure. The verdicts are also rows of `docs/research/claims.jsonl` (thread `rof5-mu5`).

**Result in one paragraph.** The package's arithmetic is right and reproducible: every headline number was recomputed here independently and matches. Its reference code has two defects and six gaps. Neither TLA+ module pasted with it can be checked as written; once made checkable, one shows a stall with no faulty validator and the other fails four properties its own text asks for. A corrected ask/un-ask model is in `formal/research_rof5_mu5/`. Nothing here changes the canonical spec, the testnet or the disposition: research only.

## 1. What was supplied

- `ROF5_MU_WEAVE_REPRO_COMPLETE_2026-11-24.zip`: 115 files, SHA-256 `69f1e4704137d8e1db8be181c006b422b7748de5071ac6a5ce4fc415ef3e2534` (matches the hash stated with it). It holds a report, new Python (a stopping-rule and gate library, a five-contact policy, an answer ledger, two adapters, 38 tests), result logs, 52 files copied from this repository at `80ca7c0`, and third-party documents.
- Three pasted texts: a recommendation, a protocol proposal with two TLA+ modules (`WovenP2_Mu5_Spec`, `WeaveUnAsk`), a charter clause, a session state machine and two versions of a `cpc_gate` function.

The package was read raw only by the `untrusted-reader` agent. Its new code is stdlib-only, opens no network connection and writes only inside its own folder, so its tests and experiments were then run on a copy. Nothing from the archive is copied into this repository. The two pasted modules are kept verbatim in `formal/research_rof5_mu5/supplied/`.

## 2. The package's claims

Checked by `docs/research/probes/rof5-mu5/independent_probes.py` (17 checks, imports nothing from the package) unless a row says otherwise.

| Claim | Verdict | How it was checked |
|-------|---------|--------------------|
| Archive hash; manifest 114 of 114 | Confirmed | `sha256sum` of the upload; `sha256sum -c SHA256SUMS.txt`: 114 OK. |
| 52 source snapshots match `80ca7c0` byte for byte | Confirmed | `cmp` against `git show 80ca7c0:…`: 37 TLA+ modules and configs, 13 probe files, the write-up and `run_core.sh`. |
| Six original research programs reproduce byte for byte | Confirmed | Re-run here from this repository's own files: all six outputs equal the committed ones. The package's twelve logs equal them too. |
| 38 of 38 tests pass | Confirmed | 38 ran, OK, on an isolated copy. One shipped log records 37, from an earlier run. |
| Experiments, 2 × 100,000 seeded draws | Confirmed | Re-run on the copy: `experiments.json` differs from the shipped file in two fields only, the Python and `cryptography` versions. |
| 243 patterns: 19 ACCEPT, 115 REJECT, 109 MU_MISSING at 0.70 | Confirmed | Enumerated independently. |
| 1,024 completions of missing evidence checked, none reverses a decision | Corrected | 1,024 = 4⁵ is the loop count. Only 356 of them complete a pattern that was already decided (34 from ACCEPT, 322 from REJECT); the other 668 start from MU_MISSING, where any outcome is allowed. None of the 356 reverses, which follows from the gate being monotone. An earlier text gave 356; both numbers are right, for different things. |
| 48 states, 59 transitions in the consent state graph | Corrected | Reproduced, but it explores 7 of the code's 8 events with one actor each. With all 8 events and 3 actors there are 58 reachable states. Its assertions restate the guards of the code under test, and neither figure is asserted by a test. |
| 4,096 paths enumerated exactly | Confirmed | Null crossing probability 147193/9765625 = 0.0151, alternative 9420352/9765625 = 0.9646. |
| Forged acceptance reaches 91.04% after five re-asks | Confirmed, as a model value | Exactly 0.910388 when each re-ask is a fresh draw at pass rate 0.3 and nothing is missing. This repository's own write-up has the same figure. It is not a measurement. |
| K\* = max(0, ⌈aS/c − a − b⌉); caps 1, 3, 5, 8, 18 at ratios 3, 5, 7, 10, 20 | Confirmed | By direct maximisation. Under a uniform prior a cap of five is optimal exactly for 6 ≤ S/c ≤ 7, with ties at both ends. Two parties with ratios 20 and 5 get caps 18 and 3, so "unprofitable for either side" does not follow. |
| TLC was not run for the package | Accurate | It says so itself. Nothing in it is new formal evidence. |

### The package's reference code

From `docs/research/probes/rof5-mu5/behaviour_probes.py`, run against the package (8 claims hold, 6 gaps, 2 defects).

Holds: a fifth outbound contact is refused; a refusal ends contact and only the recipient can reopen; a certified answer cannot be withdrawn; a Mu certificate is refused when its verifier rejects one signature of the six and, at round 1, when there is no evidence that round 0 failed; a sensor that reported a failure cannot be changed to a pass in the same epoch.

Defects:

1. **Agreement without the recipient.** After one unanswered contact, `AGREEMENT` with `actor='joint'` is accepted and the interaction becomes `MUTUAL`. The actor is a string the caller supplies.
2. **Re-rolling is not stopped.** When failed tries are withheld (they then look missing) and the sensor is asked again, the adapter accepts forged evidence in 0.9107 of 40,000 seeded runs after five re-asks (exact value 0.9104). The text asks for the opposite ("MU_MISSING must not allow rerolling"). Caching the evidence set does not help: each re-ask is new evidence. See section 4.

Gaps: the contact budget belongs to an interaction id, not to the pair (8 contacts through two ids), and there is no cooldown; the ending `EXHAUSTED` is never produced, so nothing closes a thread after the fourth contact; a first `CERTIFIED` event needs no authorization; a supersession accepts any non-empty authorization string and the ledger has no hash chain; with `min_round=0` a Mu certificate at round 0 needs no evidence; the certificate adapter keeps no state, so the same six signers pass for `YES` and for `MU_WITHDRAWN` at one height and round.

## 3. The pasted TLA+ modules

All runs, complete or not: `formal/research_rof5_mu5/README.md`. TLC 1.7.4, the version this repository pins.

### `WovenP2_Mu5_Spec`

As pasted it cannot be checked, for three reasons. TLC reports the first and the third; the second is plain from the text:

1. It extends `Naturals` and writes `-1`: 10 semantic errors.
2. It has no next-state relation.
3. `ByzVote` leaves one of the two vote sets unassigned in each branch. TLC refuses the step. Read as mathematics, a Byzantine step may replace that whole set, honest votes included.

With those three repaired and nothing else changed (`Mu5Fixed.tla`):

| Model | Certificate | Result |
|-------|-------------|--------|
| 1 Warp + 1 Weft, none faulty, rounds 0 to 4, Mu from round 4 | both axes | `Agreement` and `NoCommitAndMu` hold. Complete: 632,810 distinct states. |
| same | both axes | **A height that can never be decided, with no faulty validator**: `NotWedged` violated, 15-state trace. One validator is locked on A, the other is not; the cap of four value prevotes is spent; Mu needs both axes and a locked validator may not vote for it; locks are never released. |
| same | either axis | The same stall, 18-state trace: both validators locked on the same value A, in different rounds, their four value prevotes spent. |
| 4 Warp + 1 Weft, {w4} Byzantine (within bound), one round | both, then either | Both hold. Complete: 287,296 and 3,768,256 distinct states. |
| 4 Warp + 1 Weft, {w3, w4} Byzantine (Warp over its bound), one round | both axes | Holds. Complete: 336,384 distinct states. |
| same | either axis | `NoCommitAndMu` violated, 17-state trace: one validator decides A, another decides Mu. |
| same, rounds 0 to 4, Mu from round 4 (the proposal's fifth contact) | either axis | `NoCommitAndMu` violated, 29-state trace (found under a search bound: votes only in the last round, after every honest validator has arrived). |

The three rows with Warp over its bound have a single value, so `Agreement` cannot fail in them; what holds or is violated there is `NoCommitAndMu`.

What this says about the three "consensus laws" in the text:

- **"Either-axis is the negative control."** Not within the fault bounds: there both certificates hold in every complete run, here and in this repository's own model (`unask_4x1_either.cfg`, 850,094 states). The either-axis failure needs an axis over its bound. The "critical check" the text proposes (`unask_4x4_either` fails, `unask_4x4_both` holds) has no such answer: both 4 + 4 runs are incomplete, with no violation in 20 and 10 minutes.
- **"A local cap is safe if it never clears a lock."** For a cap each validator applies alone, the lock guard is not enough: `localcap_4x1_K1_guard.cfg` violates Agreement with a 12-state trace (it is safe only in the 1 + 1 model). In the pasted module Mu needs a quorum, so that failure does not arise; the price is the stall above, since a lock is never released and value prevotes are capped at four per validator.
- **"Mu cannot coexist with a commit."** Holds in every complete run with both axes; not shown at 4 + 4, where nothing was run: the Byzantine vote space is too large for these configurations.

The module is not a refinement of the canonical spec and has no proposals, no Nil votes and no unlock rule. `formal/formal_p2_corrected/WovenP2_Unask.tla` already models Mu as a decided value on the canonical core, with certificates that cover every earlier round and a lock release; its results stand and are not replaced by anything here.

### `WeaveUnAsk`

As pasted it does not parse (Unicode operators). Transcribed to ASCII, TLC stops with an error in the Rule-of-Five action, which reads `status'` before assigning it. With that one conjunct moved, its three invariants and its `MonotonicFinalized` property hold over 1,764 states, and four properties its own text asks for fail:

| Property | Result |
|----------|--------|
| The Rule of Five can act when the budget is spent and a question is pending | Violated, 8 states: the action also says `status` is unchanged, so it can never withdraw anything. |
| A finalized question keeps a final status | Violated, 7 states: `Supersede` takes a pending question as the replacement; answering it turns a finalized question back into `ANSWERED`. |
| A superseded answer stays superseded | Violated, 6 states: `Finalize` leaves the question in `answered`, so it is finalized again. |
| A finalized question was asked | Violated, 5 states: `Supersede` finalizes a question nobody asked. |

Also: a question is not tied to the pair that asked it; one never asked starts as `MU_WITHDRAWN`; `MU_REFRAIM` is never produced; nothing sets `mutual_reopen`; a refusal does not stop further asks.

**Corrected model: `WeaveUnAskFixed.tla`.** One status per question, a question id asked at most once, the pair recorded, a refusal that closes the pair until the answerer reopens it, and a Rule-of-Five action that withdraws the pair's unanswered questions. Six invariants and three action properties hold in both configurations (two pairs with a cap of 2: 304,653 distinct states; one pair with a cap of 5: 966,081; both complete). Three reachability probes show the rule fires and that reframing and superseding are reachable. Five deliberate faults (un-asking a finalized answer, finalizing a superseded one again, asking a closed pair, ignoring the cap, re-asking a withdrawn id) are each caught. It is an application-level model; it argues nothing about consensus.

## 4. The gate and re-asking

- Use the first pasted `cpc_gate`. The second validates with `x in (True, False, None)` and then counts with `x is True`: five passes written as `1` get through validation and return `REJECT`.
- The three-outcome gate is sound as arithmetic: missing evidence never turns a decided ACCEPT or REJECT around.
- What has to be bounded is the number of fresh draws, and a budget of five is far too many. In the model (forged pass rate 0.3 per try, failures withheld) acceptance is 0.057 with no re-ask, 0.264 with one, 0.704 with three and 0.910 with five. The control that works is at the gate: one challenge per sensor per question, issued by the gate, and a challenge that is not answered counts against that question. Only evidence that was missing for a stated reason reopens it.

## 5. Not checked

- The charter clause, the session state machine with XP, cooldown and Watchdog rules, and the reconciliation precedence: the Guild Charter and its engine are not in this repository, so nothing here can test them. `WeaveUnAskFixed.tla` covers only the ask, answer, un-ask, supersede and budget part.
- That five recurs as a "corroboration horizon" across the stack: no source here for the 5-witness threshold or the E5 bound; equal counts are not evidence of a common cause.
- The references on Zen and on *The Dancing Wu Li Masters*.
- The archive's third-party documents (PDFs, a nested ZIP, an image) were not opened.

## 6. Recommendation

1. Keep ROF-5 / MU-5 as research. Five is a budget chosen for a ratio of benefit to cost, not a law.
2. If the ask/un-ask layer is pursued, start from `WeaveUnAskFixed.tla`, and fix the two code defects first (who may record agreement; no fresh re-rolls at the gate).
3. Do not adopt `WovenP2_Mu5_Spec`. Withdrawal in consensus stays where it is modelled, in `WovenP2_Unask.tla`, and stays open at full size.
