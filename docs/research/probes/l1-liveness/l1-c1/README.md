# L1-C1: late-lock correction under a phase-synchronizer abstraction (research only)

Owner ruling (6) of the Phase 3 binding decisions, 2026-11-30: the phase-synchronizer
abstraction is accepted for research; next, a refinement D ⊑ S plus progress preservation,
adding mechanisms incrementally; **runtime HOLD**. Nothing here enters the runtime. No lock rule,
threshold, durability barrier or authorization is weakened, and nothing unlocks on a timeout
(the one timeout unlock below is a negative control). `WovenP2_Core.tla`, `WovenP2_Live.tla` and
`WovenP2_LiveFix.tla` are not edited. Nothing here is proved, and nothing here is a liveness claim
about the deployed system.

Labels: **Model-checked within completed configurations** (with its config and log), **Argued**,
**Assumed**, **Open**, and **No result** for a run stopped by its cap.

## 1. Files

| File | What |
|---|---|
| `formal/formal_p2_corrected/WovenP2_L1C1S.tla` | **S**, the abstract phase-synchronizer specification of one height. Extends `WovenP2_Inductive` (so `WovenP2_Core`, `J3`, `NoConflict`). |
| `formal/formal_p2_corrected/WovenP2_L1C1D.tla` | **D**, the detailed model: `LEVEL` 1, 2, 3 add durable round closure, lock-QC re-gossip and the collection interval, one at a time. Holds the refinement mapping (`SA == INSTANCE WovenP2_L1C1S WITH ph <- MappedPh`, `Ref_S == SA!Spec_S`). |
| `formal/formal_p2_corrected/WovenP2_L1C1MC.tla`, `WovenP2_L1C1SMC.tla` | TLC wrappers (rotation and sweep order as tuples) for D and for S alone. |
| this directory, `l1c1_*.cfg` | one config per run; the first line says what it is. |
| this directory, `l1c1_*.log` | one log per config: two `#` header lines (UTC time, the commit the tree was at, the sha256 of the config and of `WovenP2_Core`, `WovenP2_Inductive` and the four L1-C1 modules, the exact command), TLC's output, and `# exit <code> after <s> s`. |

Every run: `cd /home/user/Woven-Whale-Quantum-Ledger && nice -n 19 env WORKERS=1 timeout 1800
formal/tlc/run_core.sh <module> ../../docs/research/probes/l1-liveness/l1-c1/<cfg>` (tla2tools
v1.7.4, TLC2 2.19, one worker, BFS, no symmetry). `<module>` is `WovenP2_L1C1SMC.tla` for
`l1c1_s_*` and `WovenP2_L1C1MC.tla` otherwise. The commit in a header is the HEAD the tree was at
when the run started; for the first runs the L1-C1 modules were not yet committed, and their sha256
in the header identifies the version run (they equal the committed files: no module changed after
the first run).

## 2. The model

### 2.1 Common setting

4 Warp + 1 Weft, `Byzantine = {w4}`, `Values = {v1, v2}`, `SCHEDULED = v1`: the setting of the L1
counterexample (`../README.md` §1). That is the conjunctive fault bound (`f_W = 1`, `f_E = 0`), the
bound of `04_L1`'s theorem; the honest validators alone form a quorum on each axis (3 Warp, 1 Weft).
Two windows:

- **h3g1**: `HEIGHT = 3`, `GSR = 1`, `MaxRound = 2`. Round 0 (pre-GST) is led by Byzantine `w4`;
  round 1 is led by `e1` and is the **good round** (post-GST, honest proposer).
- **h2g2**: `HEIGHT = 2`, `GSR = 2`, `MaxRound = 3`. Rounds 0 (`w3`) and 1 (`w4`) are pre-GST; round
  2 (`e1`) is the good round.

`MaxRound` is a sentinel round: entered, never played.

### 2.2 S: the abstract phase synchronizer

A round `gr` runs through phases, each closed by a synchronizer step: ENTER (every undecided honest
validator enters `gr`, in any order, or catches up on a commit certificate), the proposal step,
then PREVOTE, PRECOMMIT and DECIDE, each a sweep in which every honest validator takes its one Core
action (or none: a decided validator; a `Stuck` validator that holds a QC its lock refuses, as
`WovenP2_Live` M1). Honest votes of a phase reach every honest validator at its boundary; the
adversary shows its votes of the round to any subset of honest validators at the boundary.

S has three abstractions, the ones L1-C1 replaces:

- **A1 closure**: the proposal is made only once every undecided honest validator is in `gr`, so
  no honest lock below `gr` can change after it;
- **A2 collection and A3 dissemination**: in a post-GST round, the honest proposer proposes
  `ChooseFrom(q, gr, K)` (P5 `choose_proposal`, changes 10 and 11) for some set `K` of valid
  certificates that contains the lock of every undecided honest validator (an oracle).

Pre-GST rounds keep three adversary powers: the honest proposal reaches any subset of honest
validators that contains the proposer; the commit-certificate relay may be withheld (catch-up is
optional); the proposer's `K` is any set of valid certificates. Post-GST a commit certificate is
relayed (P5 change 5): a validator that can catch up does so at round entry.

### 2.3 D: the mechanisms, one at a time

| Level | Mechanism added | What it replaces | Its control |
|---|---|---|---|
| 1 | **Durable round closure.** At round entry a validator sends a status that carries its lock certificate. With `CLOSE` the status is recorded in the same step as the entry (`HonestAdvanceRound`), after which Core lets it sign only in `gr`, and the floor `closed[n] = gr - 1` is recorded; no step lowers it. | A1 | `CLOSE = FALSE`: the status for `gr + 1` may be sent during `gr`'s precommit phase, before the validator precommits (`EarlyStatus`). That is the lock-after-status race. |
| 2 | **Lock-QC re-gossip.** A lock certificate sent once with its precommit (P5 change 11) in a pre-GST round may be lost (`lost`, chosen at GST). With `REGOSSIP` every status re-sends the retained lock QC, and a post-GST status arrives. | A3 | `REGOSSIP = FALSE`: the status carries no QC (a lock claim is not authority, `04_L1` §2), and a lost pre-GST certificate never arrives. |
| 3 | **Collection interval G > S + D.** In a post-GST round with an honest proposer a clock runs from the round's opening. Validators enter at a tick `<= SKEW`; each status reaches the proposer at a tick in `[entry, entry + DELAY]`; the proposer proposes exactly at its own entry plus `G` from the statuses delivered by then. A delivery at the proposal tick may come after the proposal. | A2 | `COLLECT = FALSE` (propose on entry); `SKEW > G - DELAY`; and the boundary `G = SKEW + DELAY`. |

At levels 1 and 2 collection stays abstract: the proposer waits for every deliverable status of the
round (an unbounded wait for all peers, which `04_L1` §2 item 3 rules out for a real protocol; level
3 replaces it by the timed wait).

**Every step of D is a `WovenP2_Core` step or leaves Core's variables unchanged**: the honest
signing and decision steps are S's, and S's are Core actions; every mechanism step (status, early
status, delivery, tick, proposal, phase boundaries) leaves Core's variables unchanged. TLC checks
this as the action property `Act_CoreStep == [][Next]_vars` in every passing config.

### 2.4 Refinement mapping D ⊑ S

`MappedPh == IF ph = "ENTER" /\ propMade THEN "PREVOTE" ELSE ph` (D stays in ENTER until every
laggard has entered; S leaves ENTER at the proposal). Every other variable of S maps to the D
variable of the same name, and D's own variables (`stRound`, `stCert`, `closed`, `lost`,
`propMade`, `clk`, `entAt`, `inbox`) are hidden. TLC checks `PROPERTY Ref_S` (`SA!Spec_S`, i.e.
`SA!Init_S /\ [][SA!Next_S]_SA!sAll`) on every D behaviour. The proposal step is where it bites: a D
proposal refines S's only if D's collected set contains every undecided honest lock and every
undecided honest validator has entered. Fairness is not part of `Ref_S`; progress is checked on D
directly under D's fairness (§2.5), which is the "progress preservation" step.

`Ref_S` is **stricter than behaviour**: S's proposal must equal `ChooseFrom(q, gr, K)` for a `K` that
contains every undecided honest lock, and must follow every honest entry. A D proposal with the same
value but a different `vr` (for example `(v1, -1)` where an honest validator holds `(v1, 0)`), or one
made before a laggard has entered, fails `Ref_S` even if it is acceptable to every lock. So a failure
of `Ref_S` means "D left S's abstraction here", not "unsafe" and not "no progress"; the progress
controls (`Inv_GoodRoundCommits`, `Progress`) show the behavioural failures separately.

### 2.5 Properties and fairness

- Safety, every passing config: `Inv` (Core's `CoreInductiveInv`, `Inv_QuorumBarrier`,
  `Inv_Agreement`), `J3` and `NoConflict` (S1, `WovenP2_Inductive`).
- T-GR, bounded: `Inv_GoodRoundCommits` (once a good round is over, every honest validator has
  decided), `Inv_GoodRoundHonestQC` (if nobody had decided when its proposal was made, honest
  precommits alone form a QC in it: no Byzantine vote is needed), `Inv_GoodProposalAcceptable`
  (every undecided honest lock accepts the good round's proposal).
- D's own: `Inv_NoLockAfterStatus` (no honest value precommit in a round below a status it sent,
  above the lock that status carried), `Inv_ClosedFloor` (true by construction: `closed` is a
  ghost written at entry and read only by this invariant; with no crash in the model it adds no
  check).
- Progress: `Progress == GoodRoundInWindow => <>Committed` and `Termination == <>(ph = "END")`,
  under `Fair_S` / `Fair_D`: weak fairness of every honest entry, every status delivery, the clock,
  the proposal and every synchronizer step. `EarlyStatus` (the race) and every adversary choice
  carry none.
- Non-vacuity: `Probe_NoLateLock` (an honest value precommit and an honest Nil precommit in one
  round) must be violated: the late lock is reachable in the passing model.

## 3. Results

| Config | Model, constants | Checks | Distinct states | Depth | Time | Result |
|---|---|---|---|---|---|---|
| `l1c1_s_h3g1` | S, h3g1, MaxRound 2 | safety + T-GR, Act_CoreStep | 8,764 | 37 | 17 s | No error. Complete. |
| `l1c1_s_h3g1_progress` | S, h3g1, MaxRound 2, fairness | Progress Termination | 8,764 | 37 | 13 s | No error. Complete. |
| `l1c1_s_h2g2` | S, h2g2, MaxRound 3 | safety + T-GR, Act_CoreStep | 421,270 | 57 | 3 min 55 s | No error. Complete. |
| `l1c1_s_h2g2_progress` | S, h2g2, MaxRound 3, fairness | Progress Termination | 421,270 | 57 | 1 min 10 s | No error. Complete. |
| `l1c1_d1_h3g1` | D1, h3g1, MaxRound 2 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 12,028 | 39 | 22 s | No error. Complete. |
| `l1c1_d2_h3g1` | D2, h3g1, MaxRound 2 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 12,028 | 39 | 19 s | No error. Complete. |
| `l1c1_d3_h3g1` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 193,305 | 45 | 2 min 7 s | No error. Complete. |
| `l1c1_d3_h3g1_s0` | D3, h3g1, MaxRound 2, G 2, SKEW 0, DELAY 1 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 23,637 | 44 | 27 s | No error. Complete. |
| `l1c1_d3_h3g1_s2` | D3, h3g1, MaxRound 2, G 4, SKEW 2, DELAY 1 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 732,485 | 47 | 6 min 36 s | No error. Complete. |
| `l1c1_d3_h3g1_progress` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, fairness | Progress Termination | 193,305 | 45 | 1 min 12 s | No error. Complete. |
| `l1c1_d3_h3g1_s0_progress` | D3, h3g1, MaxRound 2, G 2, SKEW 0, DELAY 1, fairness | Progress Termination | 23,637 | 44 | 22 s | No error. Complete. |
| `l1c1_d3_h3g1_s2_progress` | D3, h3g1, MaxRound 2, G 4, SKEW 2, DELAY 1, fairness | Progress Termination | 732,485 | 47 | 3 min 32 s | No error. Complete. |
| `l1c1_d1_h2g2` | D1, h2g2, MaxRound 3 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 543,813 | 60 | 7 min 22 s | No error. Complete. |
| `l1c1_d3_h2g2` | D3, h2g2, MaxRound 3, G 3, SKEW 1, DELAY 1 | safety + T-GR + D invariants, Act_CoreStep Ref_S | 2,139,819 | 45 | 30 min 0 s | **No result** (30-min cap; 529,440 still queued, no violation found) |
| `l1c1_d3_h3g1_probe` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1 | Probe_NoLateLock | 832 | 10 | 15 s | **Violated**: Probe_NoLateLock, 10-state trace |
| `l1c1_ctl_baseline` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, no CLOSE no REGOSSIP no COLLECT | Inv_GoodRoundCommits | 1,710,956 | 39 | 1 min 3 s | **Violated**: Inv_GoodRoundCommits, 39-state trace |
| `l1c1_ctl_d1_noclose` | D1, h3g1, MaxRound 2, no CLOSE | Inv_GoodRoundCommits | 102,420 | 40 | 17 s | **Violated**: Inv_GoodRoundCommits, 40-state trace |
| `l1c1_ctl_d1_noclose_status` | D1, h3g1, MaxRound 2, no CLOSE | Inv_NoLockAfterStatus | 1,987 | 10 | 15 s | **Violated**: Inv_NoLockAfterStatus, 10-state trace |
| `l1c1_ctl_d1_noclose_ref` | D1, h3g1, MaxRound 2, no CLOSE | Ref_S | 77,220 | 24 | 20 s | **Violated**: Ref_S, 24-state trace |
| `l1c1_ctl_d2_noregossip` | D2, h3g1, MaxRound 2, no REGOSSIP | Inv_GoodRoundCommits | 15,424 | 39 | 16 s | **Violated**: Inv_GoodRoundCommits, 39-state trace |
| `l1c1_ctl_d2_noregossip_ref` | D2, h3g1, MaxRound 2, no REGOSSIP | Ref_S | 7,481 | 23 | 16 s | **Violated**: Ref_S, 23-state trace |
| `l1c1_ctl_d3_noclose` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, no CLOSE | Inv_GoodRoundCommits | 895,497 | 46 | 43 s | **Violated**: Inv_GoodRoundCommits, 46-state trace |
| `l1c1_ctl_d3_noregossip` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, no REGOSSIP | Inv_GoodRoundCommits | 244,741 | 45 | 21 s | **Violated**: Inv_GoodRoundCommits, 45-state trace |
| `l1c1_ctl_d3_nocollect` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, no COLLECT | Inv_GoodRoundCommits | 530,786 | 39 | 29 s | **Violated**: Inv_GoodRoundCommits, 39-state trace |
| `l1c1_ctl_d3_nocollect_ref` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, no COLLECT | Ref_S | 5,092 | 20 | 14 s | **Violated**: Ref_S, 20-state trace |
| `l1c1_ctl_d3_nocollect_progress` | D3, h3g1, MaxRound 2, G 3, SKEW 1, DELAY 1, no COLLECT, fairness | Progress | 644,552 | - | 1 min 45 s | **Violated**: Progress (temporal), 40-state trace (lasso) |
| `l1c1_ctl_d3_skew` | D3, h3g1, MaxRound 2, G 2, SKEW 2, DELAY 1 | Inv_GoodRoundCommits | 1,476,224 | 41 | 48 s | **Violated**: Inv_GoodRoundCommits, 41-state trace |
| `l1c1_ctl_d3_skew_ref` | D3, h3g1, MaxRound 2, G 2, SKEW 2, DELAY 1 | Ref_S | 23,031 | 22 | 15 s | **Violated**: Ref_S, 22-state trace |
| `l1c1_ctl_d3_boundary` | D3, h3g1, MaxRound 2, G 2, SKEW 1, DELAY 1 | Inv_GoodRoundCommits | 296,621 | 41 | 23 s | **Violated**: Inv_GoodRoundCommits, 41-state trace |
| `l1c1_ctl_d3_boundary_ref` | D3, h3g1, MaxRound 2, G 2, SKEW 1, DELAY 1 | Ref_S | 93,470 | 25 | 24 s | **Violated**: Ref_S, 25-state trace |
| `l1c1_ctl_d1_unsafe_unlock` | D1, h2g2, MaxRound 3, UNSAFE_UNLOCK | Inv_Agreement | 214,934 | 34 | 22 s | **Violated**: Inv_Agreement, 34-state trace |
| `l1c1_ctl_d1_timeout_unlock` | D1, h2g2, MaxRound 3, TIMEOUT_UNLOCK | Inv_Agreement | 417,320 | 34 | 26 s | **Violated**: Inv_Agreement, 34-state trace |
| `l1c1_ctl_unsafe_unlock` | D3, h2g2, MaxRound 3, G 3, SKEW 1, DELAY 1, UNSAFE_UNLOCK | Inv_Agreement | 214,934 | 34 | 15 s | **Violated**: Inv_Agreement, 34-state trace |
| `l1c1_ctl_timeout_unlock` | D3, h2g2, MaxRound 3, G 3, SKEW 1, DELAY 1, TIMEOUT_UNLOCK | Inv_Agreement | 417,320 | 34 | 20 s | **Violated**: Inv_Agreement, 34-state trace |
| `l1c1_ctl_timeout_unlock_corestep` | D3, h2g2, MaxRound 3, G 3, SKEW 1, DELAY 1, TIMEOUT_UNLOCK | Act_CoreStep | 218 | 14 | 12 s | **Violated**: Act_CoreStep, 14-state trace |

`safety + T-GR` = `Inv J3 NoConflict Inv_GoodRoundCommits Inv_GoodRoundHonestQC Inv_GoodProposalAcceptable`; `+ D invariants` = `Inv_NoLockAfterStatus Inv_ClosedFloor`. For a violated run, Depth is the BFS depth when TLC stopped. Time is the `# exit … after <s> s` figure of the log, wall-clock including JVM start; TLC's own "Finished in" line is a few seconds shorter. A "(lasso)" for a temporal violation is TLC's counterexample that ends stuttering at END. Every config runs with `CHECK_DEADLOCK TRUE` (END stutters), so a complete pass also shows that no phase blocks.

Every complete run's fingerprint-collision estimate is at most 1.4E-7 (based on the actual fingerprints; each in its log).

### 3.1 What the traces show

Every progress control at h3g1 ends the same way, and each for its own reason. In round 0 (pre-GST,
led by Byzantine `w4`) `w4` sends `v2` to some honest validators and shows its prevote only to
`w2`. `w2` precommits `v2` and locks `(v2, 0)`; the others precommit Nil. That is the late lock (the
probe `l1c1_d3_h3g1_probe` reaches it in 10 states). In round 1 `e1` proposes `(v1, -1)` without
`w2`'s certificate. `w2`'s lock refuses it, the honest prevotes for `v1` lack a Warp quorum,
`w4` withholds its vote, and the round ends with nobody decided. What made `e1`'s certificate set
miss `(v2, 0)` (the state at its proposal, read from each log):

| Control | Why `e1` did not have `(v2, 0)` |
|---|---|
| `l1c1_ctl_baseline` | `e1` proposed at its own entry (clk 0, `inbox = {}`); P5's current rules have no wait. |
| `l1c1_ctl_d1_noclose`, `l1c1_ctl_d3_noclose` | `w2`'s status for round 1 was sent (`EarlyStatus`) before its round-0 precommit, so it carried no lock (`stCert[w2] = {}`); at D3 every status had arrived (`inbox = {w1, w2, w3}`, clk 3). |
| `l1c1_ctl_d2_noregossip`, `l1c1_ctl_d3_noregossip` | the once-sent round-0 certificate was lost before GST (`lost = {(0, v2)}`), and the status carried no QC; at D3 every status had arrived. |
| `l1c1_ctl_d3_nocollect` | `e1` proposed at its entry, clk 0, `inbox = {}`. |
| `l1c1_ctl_d3_skew`, `l1c1_ctl_d3_boundary` | `e1` entered at 0, the others at 1; `e1` proposed at clk 2 = entry + G, and the delivery of `w2`'s status due at tick 2 came after the proposal (`inbox = {}`). The realised skew 1 plus delay 1 equals `G = 2`. |

`l1c1_ctl_d3_nocollect_progress` is the same failure as a fair lasso: under `Fair_D` the behaviour
stutters at END with nobody decided, so weak fairness of every honest and synchronizer step does not
give a commit without the collection wait (in that trace the late lock `(v2, 0)` is `w3`'s, and
`w3` enters after the proposal). `_d1_noclose_status` fails `Inv_NoLockAfterStatus` at `w1`'s
round-0 precommit `v1`, right after `w1`'s early status (states 9 and 10).

The `_ref` controls fail `Ref_S` at the proposal step, for two different reasons (§2.4):
`_d3_nocollect_ref` and `_d3_skew_ref` because `e1` proposes before `w1`, `w2` and `w3` have entered
(S's proposal needs every undecided honest validator in the round; no lock exists yet in these short
traces); `_d1_noclose_ref` and `_d2_noregossip_ref` on the `K` clause, with a proposal of the same
value: `e1` proposes `(v1, -1)` while `w2` holds `(v1, 0)`, a mismatch in `vr` only. That is a
refinement failure, not an unsafe step. `_d3_boundary_ref` fails `Ref_S` with every validator
entered (clk 2, entries at 0 and 1): `w2`'s `(v1, 0)` is not in `inbox` at the proposal, and
`e1`'s `(v1, -1)` differs from it in `vr` only (the `K` clause, as the review found).

The two unlock controls (h2g2) end in a fork: `w1` decides `v2`, `w2` decides `v1`. Pre-GST, a value
is decided by one validator with the Byzantine precommit shown only to it, the commit relay is
withheld, and in the next pre-GST round validators locked on the other value vote for a new
proposal: through Core's `UNSAFE_UNLOCK` disjuncts in `_unsafe_unlock`, and after their locks were
dropped at the end of a round without a local commit in `_timeout_unlock`. The timeout unlock is
also not a `WovenP2_Core` step: `_timeout_unlock_corestep` fails `Act_CoreStep` at the first unlock
(14 states). The same two forks are found at D level 1 (`l1c1_ctl_d1_unsafe_unlock`,
`l1c1_ctl_d1_timeout_unlock`), whose complete must-pass partner with both switches off is
`l1c1_d1_h2g2`, and S's `l1c1_s_h2g2` is complete too. At D level 3 the partner `l1c1_d3_h2g2` is
**No result**, so the D3 controls have no complete partner at their own level. The pairing argument
for them (Argued): both forks happen in rounds 0 and 1, which are pre-GST at h2g2, and before GST level
3 has no clock and behaves as level 1 (the timed collection applies only to post-GST rounds). The
level-1 and level-3 controls stop after the same numbers of distinct states (214,934 and 417,320),
which is consistent with that argument; it is not a check of it.

## 4. Classification (the owner's ladder)

| Item | Label | Evidence |
|---|---|---|
| The original late-lock failure | **Model-checked: violated** (reported earlier, `../README.md` §4, §8.1), and reproduced in this abstraction by `l1c1_ctl_baseline` | `l1c1_ctl_baseline.log` |
| Abstract closure and collection (S): a good round commits, by honest votes alone, and every step is a Core step | **Model-checked within completed configurations** (h3g1, h2g2) | `l1c1_s_h3g1`, `l1c1_s_h2g2` |
| Progress in S under `Fair_S` | **Model-checked within completed configurations** (h3g1, h2g2) | `l1c1_s_*_progress` |
| Status sent atomically with round entry and no early status (the closure step of D1): D1 ⊑ S, T-GR, `Inv_NoLockAfterStatus` | **Model-checked within completed configurations** (h3g1, h2g2) | `l1c1_d1_h3g1`, `l1c1_d1_h2g2`; controls `l1c1_ctl_d1_noclose*` |
| **Durable** round closure (the floor survives a crash and restart) | **Argued**, per the owner's ladder: `closed` is a ghost read only by `Inv_ClosedFloor`, which holds by construction, and the model has no crash (§6) | — |
| Lock-QC re-gossip (D2): a lost pre-GST certificate is recovered from the status | **Argued**: follows from the construction (with `REGOSSIP`, `Avail` is TRUE, so D2 equals D1: 12,028 states each) plus the **Assumed** post-GST delivery of a status. The runs show D2 ⊑ S and T-GR at h3g1; only the controls carry information about re-gossip | `l1c1_d2_h3g1`; controls `l1c1_ctl_d2_noregossip*`, `l1c1_ctl_d3_noregossip` |
| Collection interval G > S + D (D3): D3 ⊑ S, T-GR, progress under `Fair_D` | **Model-checked within completed configurations** for the integer constants run (G, SKEW, DELAY) = (3, 1, 1), (2, 0, 1), (4, 2, 1) at h3g1: safety, T-GR, `Act_CoreStep` and `Ref_S` (`l1c1_d3_h3g1`, `_s0`, `_s2`) and progress under `Fair_D` (`_progress`, `_s0_progress`, `_s2_progress`). At h2g2: **No result** (`l1c1_d3_h2g2`) | `l1c1_d3_*`; controls `l1c1_ctl_d3_*` |
| That `G > S + D` is needed (strict) | **Model-checked: violated** at `SKEW > G - D` and at `G = S + D` | `l1c1_ctl_d3_skew*`, `l1c1_ctl_d3_boundary` |
| Round-entry skew bound S and dissemination bound D after GST | **Assumed** (constants of the model; no synchronizer realises them here) | — |
| Timers (real time, clock drift ρ, `T(r)`, the phase-overlap inequalities T1, T2) | **Not verified** (the clock is an integer tick; overlap is built into the phase order) | — |
| The phase decisions equal P5's post-GST decisions | **Argued** (honest guards are monotone; `l1-spec.md` §2.6) | — |
| Eventual existence of a good round (a synchronizer theorem) | **Open** (here a good round is placed in the window by `HEIGHT` and `GSR`) | — |
| Unsafe unlock and timeout-based unlock | **Model-checked: violated** (`Inv_Agreement`) at D levels 1 and 3; the timeout unlock is also **excluded** by `Act_CoreStep` (it is not a Core step). Complete partner at level 1 (`l1c1_d1_h2g2`); none at level 3 (§3.1) | `l1c1_ctl_*unsafe_unlock`, `l1c1_ctl_*timeout_unlock*` |

## 5. What is Assumed and what is Open

**Assumed** (hypotheses of every passing run):

- **Skew**: after GST every undecided honest validator enters the round within `SKEW` ticks of
  its opening (the clock at level 3; at levels 1 and 2, entry before the proposal).
- **Dissemination**: after GST a status reaches the proposer within `DELAY` ticks of the sender's
  entry (level 3), or before the proposal (levels 1, 2); the commit-certificate relay arrives by the
  next round entry; an honest proposal reaches every honest validator; honest votes of a phase reach
  every honest validator by its boundary.
- **Phase overlap**: no honest validator times out its proposal wait before the proposal arrives,
  and none leaves a phase early (the phase order).
- **Fairness**: weak fairness of every honest entry, status delivery, clock tick, proposal and
  synchronizer step (`Fair_S`, `Fair_D`); none for the adversary.
- **Fault bound**: conjunctive, `|Byzantine ∩ Warp| <= f_W` and `|Byzantine ∩ Weft| <= f_E`
  (ASSUME `S_Assumptions`).
- GST at a round boundary (`GSR`), and a good round inside the window.

**Open**: the existence of a good round after GST (that some post-GST round has an honest proposer,
bounded skew, the dissemination bound and adequate timers). That needs a synchronizer (pacemaker)
theorem; `04_L1` §4 states it as an obligation, and proposer rotation alone does not give it. Also
Open: unbounded rounds and heights (the windows here are 2 and 3 played rounds), 4 × 4, and crash
and recovery.

## 6. Restrictions and reductions (what a pass does not cover)

- **Sweep order** (Argued exact): within PREVOTE, PRECOMMIT and DECIDE the honest steps run in the
  fixed order `ORDER`. Each reads only its own state, the votes of earlier phases and the boundary's
  view, so the steps of one phase commute and every order reaches the same end-of-phase state;
  catch-up is done at round entry, where it is order-independent. Entries (ENTER) run in any order.
- **R1** (as `WovenP2_Live` and `formal/tlc`'s MaxAdversary): the whole Byzantine ballot of the
  played rounds exists from `Init`. Sound for the safety invariants by monotonicity (Argued in
  `formal/tlc/README.md`); for progress, Argued as in `WovenP2_Live` R1.
- **R4-like**: the adversary shows its votes only to validators for which that changes the one
  predicate that reads them (`PvUseful`, `PcUseful`). Exact: no other guard reads those views.
- **Byzantine proposals**: any valid proposal, or none, to each honest validator separately
  (equivocation included). Honest proposers do not learn certificates from proposals' proofs.
- **Pre-GST rounds**: honest votes still reach everyone at the phase boundary. Only proposal loss,
  certificate loss and a withheld commit relay are modelled. A restriction of pre-GST behaviour.
- **No crash** (`CRASH_ENABLED = FALSE`): the durable part of closure is not exercised. In Core a
  crash and `ResumeIncompleteHeight` can lower `curRound` to `rMaxSigned + 1`; the durable floor
  would add the guard `rResume > closed[n]` to it. In this phase model a validator re-entering an
  old round cannot act there, so the race through a crash is not expressible. Argued only.
- **Levels 1 and 2 coincide behaviourally** with re-gossip on (12,028 states each): with the QC in
  every status, nothing is lost after GST. Level 2's content is the lossy channel and its control.
- **One placement**: one Byzantine validator (`w4`), two windows, `Values = {v1, v2}`. 4 × 4 was not
  run (§8).

## 7. Reconciliation with `04_L1_late_lock_correction.md`

The owner-supplied document (`docs/research/external/2026-11-30-four-deliverables-v2/original/`,
sha256 `0e21f58e…d4f8d`) is data, not canonical. Its mechanisms against this model:

| `04_L1` | Here |
|---|---|
| §2.1 close all lower-round slots at entry, durably; a status with the latest lock QC | Level 1 (`CLOSE`): the status is recorded with the entry step. Durability across restart: not modelled (Argued). The status carries the lock QC only, not the "highest verified prior-round PV QC known". |
| §2.2 retain and re-gossip lock QCs, retry at round entry | Level 2 (`REGOSSIP`): the QC rides on every round-entry status; a pre-GST once-sent certificate may be lost. Periodic re-gossip within a round and bandwidth bounds are not modelled. |
| §2.3 a synchronizer with bounded post-GST skew S | Assumed (`SKEW`); no synchronizer is modelled. Its theorem is Open. |
| §2.4 the proposer waits G from its entry, a newer QC before the proposal replaces the candidate, no amendment after it | Level 3: the proposal is made at entry + `G` from what has arrived; one proposal per round. |
| §2.5 proposal and prevote windows cover skew, collection, delivery | Assumed (phase overlap, built into the phase order). |
| §3 conditional good-round theorem: with `G_real > S + D` the proposal's QC round is at least every honest lock round, every honest node prevotes it, an honest PV and PC QC form, no Byzantine vote is needed | `Inv_GoodProposalAcceptable`, `Inv_GoodRoundHonestQC`, `Inv_GoodRoundCommits`: Model-checked within completed configurations for the constants run. The strictness of `G > S + D` is matched by `l1c1_ctl_d3_boundary`. |
| §3 (last paragraph, line 29) "without closure the collection theorem is unsound" | `l1c1_ctl_d1_noclose_status`: `Inv_NoLockAfterStatus` violated (10 states); `_noclose`: no commit. |
| §3 (last paragraph, line 29) "a quorum of entry reports alone does not imply every honest lock is represented" | Not run as a separate control here (the scout's count-based variant). The timed collection of every status is the modelled alternative. Next step candidate. |
| §4 clock-rate error ρ, `T_good`, phase deadlines | Not verified (integer ticks, no drift). |
| §4 eventuality needs a synchronizer theorem; fairness of aggregate `Next` is insufficient | Agreed: fairness here is per action; good-round existence is Open. |
| §5 the added steps map to stuttering or existing round-advance actions, so S1 safety transfers | `Act_CoreStep` holds in every passing config; `Inv`, `J3`, `NoConflict` hold there. |
| §6 campaigns: original schedule; remove closure; remove collection; drop the QC relay once; unsafe control (unlock on timeout or relax stage 2) | `l1c1_ctl_baseline`; `_d1_noclose*`, `_d3_noclose`; `_d3_nocollect*`; `_d2_noregossip*`, `_d3_noregossip`; `_unsafe_unlock`, `_timeout_unlock*`. Not run: crash after a durable lock, future-QC injection, conflicting same-round QCs, witness delay and quarantine, skip scheduling, 4 + 4. |

**Bounded rounds.** `04_L1` §4 ("with bounded finite rounds the checker cannot establish unbounded
progress by forcing a commit or removing timeouts at the final round") and §6 ("finite prefix
reachability alone is insufficient") apply here in full. `Progress` is a commit **within the window**:
`MaxRound` is a sentinel, every behaviour ends by stuttering at END, and a good round is placed in the
window by the constants. No timeout is removed and no commit is forced at the last round (the phase
guards never read `decided` or a commit QC), but the checks say nothing about unbounded rounds or
heights, which stay Open (§5), and nothing about a good round's existence.

**Fault bound.** `04_L1` §3 assumes at most `f` Byzantine validators on **each** axis (conjunctive)
and cites S1's same-round uniqueness, which S1 states under the **disjunctive** bound (at most `f`
on at least one axis). The conjunctive hypothesis implies the disjunctive one, so the citation is
sound; the two documents state different fault models. This model assumes the conjunctive bound
(it needs an honest quorum on each axis for an honest-only commit). Its safety checks therefore say
nothing about the disjunctive-only region (one axis over its bound), where S1's results apply.

**Relation to `WovenP2_LiveFix`.** LiveFix's candidate is one global oracle (`CertsFlushedFix`)
plus a fairness assumption (`DeliverCertFix`). S is the same shape of oracle; D replaces it by
closure, re-gossip and a timed collection, each with a control. D is not checked against
`WovenP2_Live` (its asynchronous rounds); the link to P5 timing is the Assumed skew and
dissemination bounds.

## 8. Next mechanism to add

**First, make re-gossip carry information (review I3).** With `REGOSSIP` on, `Avail` is TRUE and
D2 equals D1, so re-gossip is Argued, not checked. A D2 variant should let a status itself be lost
before GST (statuses of pre-GST round entries, e.g. round 1 at h2g2) and re-send the retained QC at
each later entry and periodically, so that recovery is a model behaviour rather than a definition.
It was not run in this wave: at h2g2, D3 already exceeds the 30-minute cap, and D1/D2 take 7 minutes.

**A synchronizer for round entry** (`04_L1` §2.3), so that the skew bound `SKEW` becomes a
consequence rather than a constant: per-validator round entry on authenticated round-advance
evidence (a timeout certificate, or `WovenP2_Live`'s `WeakCert` skips), with the property "after
GST every honest validator enters each round within S of the first" checked on a tick model, and its
control (skips without a bound). Two smaller items fit before it: the count-based collection control
(`04_L1` §3, "hidden lock outside report quorum"), and crash and resume with the durable floor
(`rResume > closed[n]`, a stronger guard on Core's `ResumeIncompleteHeight`), with a volatile-floor
control; the latter needs per-validator rounds that the phase model does not have. Then 4 × 4
(`{w4, e1}`), where only a capped run is expected within 30 minutes.
