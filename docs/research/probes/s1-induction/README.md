# S1 / O3: an inductive lock-evidence invariant for the canonical spec

Research work package S1 (open item O3), owner-authorised 2026-11-29. Spec:
`formal/formal_p2_corrected/WovenP2_Core.tla` (unchanged). New modules:

- `formal/formal_p2_corrected/WovenP2_Inductive.tla`: the candidates J0 to J3, the
  generators for TLC's inductiveness checks, `NoConflict` and `Msg_J0`.
- `formal/formal_p2_corrected/WovenP2_InductiveLocal.tla`: obligation (2) for one
  validator with the certificates as free variables (section 3).
- `formal/formal_p2_corrected/WovenP2_InductiveErased.tla` (2026-11-30): the global
  model with decisions and Byzantine precommits erased (Lemma E of `proof.md`), for the
  caveat N1 runs (section 12).
- `formal/formal_p2_corrected/WovenP2_InductiveLemmas.tla` (2026-11-30): bounded TLC
  checks of the lemmas of the written proof.
- `proof.md` (this directory, 2026-11-30): the written proof of obligations (1) to (3) for
  every round, roster and Byzantine set, case by case over the Core actions.
  **Status after it: section 12.**

The configs are `formal/formal_p2_corrected/ind_*.cfg`, beside the modules as
`run_core.sh` requires. Every log is in this directory under the config's name
(`<config>.log`; the JVM's proxy-option banner lines were removed). Every run
used `formal/tlc/run_core.sh` (tla2tools v1.7.4, which reports TLC2 2.19 of
08 Aug 2024) with a 60-minute cap (`timeout 3600`; 15 minutes for the local
mutant control). The first commit's runs used `WORKERS=2`; the review
revisions' runs used `WORKERS=1`. Each log's own header line says which ("with
N workers"), and the log index at the end (section 11) lists every log with
its config, worker count and the config's sha256:

```sh
WORKERS=1 formal/tlc/run_core.sh WovenP2_InductiveLocal.tla ind_local_nodec_J2_r3_v2.cfg
```

Names: `r<k>` is the number of rounds, `Rounds = {0, ..., k-1}`, so `r2` is
MaxRound = 1 and `r3` is MaxRound = 2. `v<k>` is the number of values.

## 1. The obligations and the candidate

For a candidate J:

1. `Init => J`;
2. `J /\ [Next]_vars => J'` (inductiveness);
3. `J => NoConflict` under `DisjunctiveFaultBound`, where
   `NoConflict == no two precommit QCs for different values, in any rounds`.
   The checks also include `Inv_QuorumBarrier` and `Inv_Agreement`.

The final candidate is

```
J == J3 == TypeOK /\ Inv_ProofHist /\ Inv_SingleSlotUniqueness /\ Inv_PrecommitJustified
           /\ Inv_PrevoteRespectsPriorPrecommit /\ Inv_LockProvenance /\ Inv_LockMaxPrecommit
           /\ Inv_RoundDiscipline /\ Inv_DecideProvenance
```

that is, the core's `CoreInductiveInv` plus one new conjunct, `Inv_ProofHist`.
(`Inv_PrecommitJustified` is the second conjunct of `Inv_LockProvenance`, written
on its own for J0.) In words: a lock, and every honest value precommit, is
justified by a prevote certificate in its round; a lock is the validator's own
highest value precommit; an honest validator that precommitted `v` in `r0` and
prevotes `w ≠ v` in a later round `r` holds a prevote certificate for `w` from a
round in `[r0, r)`; a validator signs nothing above `rMaxSigned ≤ curRound`, and
nothing in its current round while it is in PROPOSE with a known lock; and a
recorded unlock proof is a real one.

`Inv_ProofHist` is needed because the core's `TypeOK` does not type
`pvProofHist`. It types it and says `pvProofHist[n][r] ≠ -1` only for a value
prevote in `r`, with a proof round `< r` that has a prevote QC for that value. J
without it is also inductive by the same argument (section 6): no other conjunct
reads `pvProofHist`. It is kept because it shrinks the domain TLC enumerates.

## 2. How the checks are set up

**Standard TLC inductiveness check.** `INIT IndInit_Jk` with `IndInit_Jk ==
(generator) /\ TypeOK /\ Jk` and `INVARIANT Jk`, with the spec's `Next`. The
generator enumerates a superset of the states satisfying `TypeOK /\ Jk` (each
generator conjunct is either a type set or a conjunct of `Jk` used early as a
filter; the module comments say which), so the initial states are exactly the
`TypeOK /\ Jk` states over the constants. TLC checks `Jk` on every successor. A
violation is a counterexample to induction (CTI), a two-state trace. On success
the search ends at depth 1 with an empty queue: every successor is already an
initial state. For obligation (2) on a global roster, the Byzantine sets must
range over every subset (`IndInitAnyByz_J3`; section 4).

**What this bounds.** The check is not bounded by reachable depth: it covers
every state of the type domain that satisfies `Jk`, reachable or not. It is
bounded by the constants: the roster, the Byzantine set, `Rounds` and `Values`
fix the type domain. A complete run is a result for those constants only.

**Symmetry.** Values are permuted (and honest validators per axis in the global
checks). Every definition in the core and here is invariant under these
permutations.

## 3. Decomposition: one validator with free certificates

The type domain of the full roster is far beyond TLC. At 4 × 4 with
one Byzantine validator per axis and two rounds, the honest prevote sets alone
number `4^12 ≈ 1.7·10^7` (single-slot), before precommits and local variables.
Obligation (2) is therefore checked on one validator, with every other
validator abstracted to the set of certificates that exist.

`WovenP2_InductiveLocal.tla` runs the core's own `Next` with one honest
validator (`Warp = {w1}`, `Weft = {e1}`, `Byzantine = {e1}`) and the config
overrides `HasPrevoteQC <- LocPVQC`, `HasPrecommitQC <- LocPCQC`: every guard and
every conjunct reads the certificates from the free variables `qcPV`, `qcPC ⊆
Rounds × Values`. The initial states range over every pair of certificate sets.
`QCGrow` adds one certificate (it stands for any other validator's vote, honest
or Byzantine, completing a quorum). `OverrideCheck` (config
`ind_local_J3_r2_v2_override.cfg`) confirms the overrides are in force.

**Why the local check covers every roster and Byzantine set (Argued).**
For honest `n`, let `J_n` be the conjuncts of J about `n`: its variables, its
own messages (`m.s = n`) and the certificate predicates. By inspection of each
conjunct, `J = TypeOK_byz /\ ∀ n ∈ Honest : J_n`, and the certificate
predicates occur in `J_n` only positively (`HasPrevoteQC` in
`Inv_PrecommitJustified`, `Inv_LockProvenance`, `Inv_ProofHist` and the
consequent of `Inv_PrevoteRespectsPriorPrecommit`; `HasPrecommitQC` in
`Inv_DecideProvenance`). Every honest action of `n` changes only `n`'s
components and adds one message signed by `n`; its guard reads other validators
only through `HasPrevoteQC` and `HasPrecommitQC` (checked action by action in
the core: `OwnPrevote`, `OwnPrecommit` and `Resume`'s `ownPCs` read only `n`'s
messages). Byzantine actions change only the Byzantine sets, so they only add
certificates. Now take any roster, any Byzantine set, a global state `G` with
`J(G)` and a step `G → G'`. Map `G` to the local state `π_n(G)`: `n`'s
components, `n`'s messages, and `qcPV`, `qcPC` set to the certificates that
exist in `G`, and the Byzantine sets full (with the overrides nothing but `TypeOK`
reads them). Rename `n` to `w1`; nothing in J or `Next` depends on the
identity or axis of `n` except through the overridden quorum predicates. Then
`J_n(G)` is `J_loc(π_n(G))`.

- If the step is an action of `n`, the same action instance is enabled in
  `π_n(G)` and leads to `π_n(G')` with the certificates of `G`. The local check
  gives `J_loc` there. The certificates of `G'` are a superset (messages only
  grow), reached by `QCGrow` steps, and the local check covers those too
  (every `J_loc` state is initial there, and `QCGrow` is in `LocNext`).
- For every other validator `m`, `π_m(G')` is `π_m(G)` with more certificates:
  `QCGrow` steps again.

So `J(G')`. The local result at given `Rounds` and `Values` therefore holds for
every roster and every Byzantine set, with nothing assumed about the fault
bound (obligation (2) does not need it; only (3) does).

**Decision part (Argued, three lines).** `J2` does not read `decided` or
`HasPrecommitQC`, and no action other than `HonestDecide` reads them. So `J2`
is inductive under `LocNext` iff it is inductive under `LocNextNoDec` from the
states with `decided = Nil` everywhere and `qcPC = {}` (`LocInitNoDec_J2`):
every other step commutes with erasing `decided` and `qcPC`, and `HonestDecide`
and a precommit-certificate `QCGrow` leave every variable `J2` reads unchanged.
The remaining conjunct `Inv_DecideProvenance` is preserved by `HonestDecide`
(its guard is a precommit QC), by `QCGrow` (monotone) and trivially by every
other action. The direct `J3` runs at two rounds (with `decided` and `qcPC`
free) confirm this; the erased runs (`ind_local_nodec_*`) carry the larger
rounds, because a free `qcPC` multiplies the domain by `2^(|Rounds|·|Values|)`.

## 4. Byzantine sets in the global checks: every subset for (2), all for (3)

*(Revised after the review of 2026-11-29, finding I1.)*

**Obligation (2) needs every subset.** `IndInitAnyByz_J3` lets `byzPrevotes`
and `byzPrecommits` range over every subset of `{(b, r, v)}`. Only those
configs (`*_anybyz*`) check (2) literally. The other `IndInit_*` initial
predicates fix the sets to everything (`MaxByz`), and from such states they
are not a check of (2). Two reasons:

- J reads certificates positively, so `J(s) ⇒ J(s⁺)`, but not
  `J(s′⁺) ⇒ J(s′)`. Suppose a successor breaks J because it lacks a
  certificate that a Byzantine vote could supply. From `s⁺` that certificate
  is present, so the successor looks fine.
- With every Byzantine record present, `ByzantinePrevote` and
  `ByzantinePrecommit` are never enabled.

The reviewer's mutant shows the effect: a precommit guard that counts only
Warp signers. It is now a config override,
`HonestPrecommitAndLock <- MutPrecommitAndLock` (`WovenP2_Inductive.tla`). The
every-subset runs catch it, and the full-Byzantine run does not (5.6).

There is one exception. With `Byzantine = {}` the full set is empty, so
`ind_global_1x1_r2_J3.cfg` is literal.

The local model of section 3 is not affected. It never reads the Byzantine
sets (the overrides replace both certificate predicates), and its certificate
sets are free, so they include every set a Byzantine subset can produce. The
reviewer confirmed that the overrides reach the core's action guards.

**Obligation (3) may use the full sets (Argued).** `NoConflict` and
`Inv_QuorumBarrier` read only the messages, and can only become false as
messages are added. Two cases:

- **On the J-states.** For a state `s` with `J(s)`, let `s⁺` be `s` with the
  Byzantine sets full. `J(s⁺)` holds, because J is positive in the
  certificates and the Byzantine records it types stay well typed. `s⁺` is
  therefore among the checked states, and `NoConflict(s⁺) ⇒ NoConflict(s)`.
- **At the message level.** `Msg_J0` is positive in the certificates too, so
  `Msg_J0(s) ⇒ Msg_J0(s⁺)`. Then `Msg_J0 ⇒ NoConflict` checked on the full sets
  gives it on every subset.

No reachability claim is needed for (3) in this form, because the checked
sets are the J-states (or the `Msg_J0` message sets), not the reachable
states. The reachability form (the TLC README's `MC_MaxAdversary` argument)
is not used here.

## 5. Results

### 5.1 Iterations of J (obligation (2), local, two rounds, two values)

| J | Config | TLC result | Distinct states | Time | CTI and how it was resolved |
|---|---|---|---|---|---|
| J0 (message-level: what the proof of (3) uses) | `ind_local_J0_r2_v2.cfg` | `Invariant J0 is violated` | 7,469,569 (initial states, then the CTI) | 6 min 19 s | Lock `(Nil, -1)` with an own precommit for `v1` in round 0 (J0 does not tie the lock to the precommits); the validator prevotes `v2` in round 1 as an unlocked validator, with no certificate for `v2`. Fixed by `Inv_LockProvenance` and `Inv_LockMaxPrecommit` (J1). |
| J1 = J0 + lock evidence | `ind_local_J1_r2_v2.cfg` | `Invariant J1 is violated` | 2,492,930 | 2 min 37 s | In round 0 at step PREVOTE, the validator already has a prevote for `v2` in round 1 (J1 allows a vote above the current round). It precommits `v1` in round 0, and the round-1 prevote then departs from it with no certificate for `v2`. Fixed by `Inv_RoundDiscipline` (J2). |
| J2 = J1 + round discipline | `ind_local_J2_r2_v2.cfg` | `No error has been found`, depth 1, queue 0 | 407,016 | 38 s | none |
| J3 = J2 + decision provenance | `ind_local_J3_r2_v2.cfg` | `No error has been found`, depth 1, queue 0 | 339,368 | 33 s | none |

The J0 to J3 runs first used an earlier ordering of the generator. All four were
re-run against the committed modules with the same result. J1 and J3 were
re-run at the first commit, with the same counts. J0 and J2 were re-run in the
review revision with 1 worker. The table gives the numbers
of the committed logs, which are these re-runs. The first runs gave J0
7,469,570 distinct states at the stop in 7 min 35 s, and J2 407,016 in 35 s.
A violating run stops at the first CTI a worker reaches, so its count at the
stop is not exact. ### 5.2 Obligation (2), local (every roster and Byzantine set by the Argued decomposition of section 3)

One honest validator, certificates free (`qcPV`, `qcPC`), crash and resume on,
`UNLOCK_ENABLED = TRUE`, `UNSAFE_UNLOCK = FALSE`, value symmetry. "Distinct" is
after symmetry; every complete run ends at depth 1 with 0 states left on the
queue (every successor is an initial state, so every successor satisfies J).

| Config | Checks | Rounds | Values | TLC result | Distinct states | Time |
|---|---|---|---|---|---|---|
| `ind_local_J3_r2_v2.cfg` | J3, `decided` and `qcPC` free | 2 (MaxRound 1) | 2 | `No error has been found` | 339,368 | 33 s |
| `ind_local_J3_r2_v2_override.cfg` | J3 and `OverrideCheck` | 2 | 2 | `No error has been found` | 339,368 | 37 s |
| `ind_local_nodec_J2_r3_v2.cfg` | J2, erased (section 3) | 3 (MaxRound 2) | 2 | `No error has been found` | 607,532 | 1 min 24 s |
| `ind_local_nodec_J2_r3_v3.cfg` | J2, erased | 3 (MaxRound 2) | 3 | `No error has been found` | 5,035,464 (53,291,632 generated) | 45 min 55 s |
| `ind_local_nodec_J2_r4_v2.cfg` | J2, erased | 4 (MaxRound 3) | 2 | **No result**: stopped at the 60-minute cap while TLC was still computing initial states (8,388,608 computed; no successor had been checked). Log `ind_local_nodec_J2_r4_v2_timeout_gen1.log` | — | 60 min |

The constants are exactly those in the table: Rounds = {0, 1} or {0, 1, 2},
and 2 or 3 values. A result at more rounds or values does not follow from one
at fewer without an embedding argument (a state over smaller constants is a
state over larger ones, with J and Next restricted), which is not written
(review M2). Nothing here relies on it. The r3 v3 run does not cover r2 v3 for
that reason, so **J3 at 2 rounds × 3 values has no result**.

Not run to a result: the direct J3 check at two rounds and three values (stopped
by hand after 8.4 million initial states, because a free `qcPC` multiplies the
domain; the erased runs replace it). The r4 run used the first ordering of the
generator (proof history enumerated last); moving it earlier
(`ind_local_nodec_J2_r3_v2.cfg` re-run: the same 607,532 states, 96 s before,
85 s after) does not change the state set, and would not bring four rounds under
the cap: the count grows about a hundredfold per added round.

### 5.3 Global checks (literal, full roster, small)

The standard check on the full spec, with every validator explicit, at the
smallest rosters. Crash and resume on, `DUMP_BYZ = FALSE`. *Revised after
review finding I1:* only the rows marked "(2), literal" check obligation (2).
They are those whose Byzantine sets range over every subset, or whose
Byzantine set is empty. The rows marked "full-Byzantine J-states only" start
from J-states with every Byzantine record present (section 4). They are **not
a check of (2)**, and they are kept as the first commit's record and as the
blind-spot evidence. All TLC results below are complete runs, depth 1 with an
empty queue, unless marked otherwise.

| Config | Roster, Byzantine | Fault bound | Rounds | What it checks | TLC result | Distinct states | Time |
|---|---|---|---|---|---|---|---|
| `ind_global_1x1_r2_J3.cfg` | 1 Warp + 1 Weft, none | both within | 2 (MaxRound 1) | (2), literal (no Byzantine validator) | `No error has been found` | 150,633 | 1 min 35 s |
| `ind_global_1x1e_r2_J3_anybyz.cfg` | 1 + 1, {e1}, every subset | Warp within, Weft over | 2 (MaxRound 1) | (2), literal | `No error has been found` | 78,344 | 16 s (1 worker) |
| `ind_global_1x1e_r3_J3_anybyz.cfg` | same | same | 3 (MaxRound 2) | (2), literal | `No error has been found` | 13,194,720 (113,220,960 generated) | 56 min 19 s (1 worker) |
| `ind_global_2x1e_r1_J3_anybyz.cfg` | 2 + 1, {e1}, every subset | Warp within | 1 (MaxRound 0) | (2), literal; no cross-round content | `No error has been found` | 10,480 | 8 s |
| `ind_global_2x1e_r2_J3_anybyz.cfg` | 2 + 1, {e1}, every subset | Warp within | 2 (MaxRound 1) | (2), literal | **No result**: the 60-minute cap (1 worker) was reached while TLC was still computing initial states (8,388,608 computed; no successor checked); log `ind_global_2x1e_r2_J3_anybyz_timeout.log` | — | 60 min |
| `ind_global_2x1e_r1_J3_maxbyz.cfg` | 2 + 1, {e1}, full | Warp within | 1 | full-Byzantine J-states only | `No error has been found` | 863 | 3 s |
| `ind_global_2x1e_r2_J3.cfg` | 2 + 1, {e1}, full | Warp within | 2 | full-Byzantine J-states only | `No error has been found` | 75,653 | 1 min 37 s |
| `ind_global_4x1ctl_r2_J3.cfg` | 4 + 1, {w3, w4, e1}, full | both over | 2 | full-Byzantine J-states only | `No error has been found` | 1,029,933 | 20 min 7 s |
| `ind_global_2x1e_r3_J3.cfg` | 2 + 1, {e1}, full | Warp within | 3 | full-Byzantine J-states only | **No result**: stopped by hand after about 11 minutes, still computing initial states (1,048,576 computed); log `ind_global_2x1e_r3_J3_stopped.log` | — | — |

**Only one honest validator in the multi-round literal runs.** Every
every-subset run with more than one round is on 1 + 1 `{e1}`: `Warp = {w1}`,
`Weft = {e1}`, `Byzantine = {e1}`. That is the local model's roster, with real
certificates instead of free ones, so its certificate sets are among the local
model's. These runs therefore do not exercise the step from one validator to
many (the decomposition of section 3, Argued). The only literal run with two
honest validators is 2 + 1 `{e1}` at MaxRound 0, which has no cross-round
content. 2 + 1 at MaxRound 1 has no result.

*Correction (2026-11-30).* `ind_global_1x1_r2_J3.cfg` has `Byzantine = {}`, so `w1` and
`e1` are both honest. It is a literal run with two honest validators at MaxRound 1, though
with no Byzantine validator. The paragraph above undercounts it. Section 12 adds runs with
two honest validators and every Byzantine prevote subset at MaxRound 1 (2 + 1 `{e1}`).
Two honest validators at MaxRound 2 have no result (section 12.3).

Not attempted with every subset: 4 + 1 `{w3, w4, e1}`. Its three Byzantine
validators give `2^12` subsets per message kind at two rounds, which does not
fit the time cap. So "J stays inductive with both axes over the bound" rests
on the local model and the decomposition argument (Argued), not on a literal
global run.

### 5.4 Obligation (1)

`INIT Init` (the core's) and `INIT InitMaxByz` (Byzantine sets full), `NEXT
NoStep`, `INVARIANT J3`, at the three regimes of the TLC README: 4 × 4 with
three rounds (MaxRound = 2), Byzantine `{w1}/{e1}`, `{w1, w2}/{e1}` and
`{w1, w2}/{e1, e2}`. All six (`ind_init_4x4_reg{1,2,3}_r3_{Init,InitMaxByz}.cfg`):
`No error has been found`, 1 distinct state, 3 s each. The local and global
inductiveness runs also check J on their initial states, which include `Init`
restricted to their constants. `ind_local_init_r3_v3.cfg` checks `Init` with
every pair of certificate sets: `No error has been found`, 45,760 distinct
states. These one-state runs add nothing to the inspection that follows (review M9):
`Init` does not depend on the Byzantine set beyond the domain of `Honest`. (1)
holds for every roster by inspection: in `Init` every message set
is empty, every lock is `(Nil, -1)`, and each conjunct of J is then vacuous or
immediate.

### 5.5 Obligation (3)

Two forms.

- **On the J-states** (`ind_global_*_safety.cfg`: `INIT IndInit_J3`, `NEXT
  NoStep`, invariants `NoConflict`, `Inv_QuorumBarrier`, `Inv_Agreement`):
  every state satisfying TypeOK ∧ J3 at the constants.
- **At the message level** (`ind_msg_*.cfg`: `INIT MsgInit`, invariants
  `NoConflict`, `Inv_QuorumBarrier`): every message configuration satisfying
  `Msg_J0` (single slot, precommits justified, prevotes respect earlier
  precommits; Byzantine sets full). `J => Msg_J0` conjunct by conjunct, and
  `NoConflict` reads only the messages, so `Msg_J0 => NoConflict` gives `J =>
  NoConflict`. By section 4 the full Byzantine sets cover every subset. This
  form reaches rosters with four validators on an axis, because the local
  variables drop out.

Every row below uses the full Byzantine sets. For (3) that is sound by the
monotonicity argument of section 4, which is **Argued**. So these results are
"Model-checked (complete) under the full-Byzantine reduction (Argued)".

| Config | Roster, Byzantine | Fault bound | Rounds | TLC result | Distinct states | Time |
|---|---|---|---|---|---|---|
| `ind_global_1x1_r2_J3_safety.cfg` | 1 + 1, none | both within | 2 | `No error has been found` | 150,633 | 1 min 31 s |
| `ind_global_2x1e_r2_J3_safety.cfg` | 2 + 1, {e1} | Warp within, Weft over | 2 | `No error has been found` | 75,653 | 1 min 37 s |
| `ind_msg_4x1_r1.cfg` | 4 + 1, {w4} | both within | 1 | `No error has been found` | 684 | 1 s |
| `ind_msg_4x1_r2.cfg` | same | same | 2 | `No error has been found` | 2,304,048 (28,613,764 generated) | 30 min 1 s |
| `ind_msg_1x4_r1.cfg` | 1 + 4, {w1, e4} | Warp over, Weft within (f = 1): the shape of Regime 2 | 1 | `No error has been found` | 116 | 0 s |
| `ind_msg_1x4_r2.cfg` | same | same | 2 | `No error has been found` | 58,246 | 44 s |
| `ind_msg_4x4reg1_r1.cfg` | 4 × 4, {w1, e1} (Regime 1) | both within | 1 | `No error has been found` | 11,204 | 32 s |
| `ind_msg_4x4reg2_r1.cfg` | 4 × 4, {w1, w2, e1} (Regime 2) | Weft within | 1 | `No error has been found` | 4,110 | 4 s |

At 4 × 4 only one round is in reach (Regime 2 has five honest validators: two
rounds give `4^10` single-slot prevote sets before precommits). One round is
the one-round product rule, already Proved (§2.2 of the maths document); the
cross-round content of (3) at 4 × 4 rests on the written argument of section 6.2 (Argued, not machine-checked).

### 5.6 Negative controls

| Config | What is changed | Expected | TLC result |
|---|---|---|---|
| `ind_local_J3_r2_v2_unsafe.cfg` | `UNSAFE_UNLOCK = TRUE`, `UNLOCK_ENABLED = FALSE` (as `p2_1x1_unsafe.cfg`) | CTI | `Invariant J3 is violated`, 29 s: locked on `(v1, 0)`, the validator prevotes `v2` in round 1 with no certificate for `v2` |
| `ind_global_4x1ctl_r2_J3_safety.cfg` | both axes over the bound (4 + 1, {w3, w4, e1}) | (3) fails | `Invariant Inv_QuorumBarrier is violated by the initial state`: honest `w1` prevoted `v1` and `w2` prevoted `v2` in round 0, and the three Byzantine validators complete a prevote QC for each |
| `ind_msg_1x4ctl_r1.cfg`, `ind_msg_1x4ctl_r2.cfg` | 1 + 4, {w1, e3, e4}: both over | (3) fails | `Invariant Inv_QuorumBarrier is violated by the initial state` |
| `ind_msg_4x4reg3_r1.cfg` | Regime 3 | (3) fails | `Invariant Inv_QuorumBarrier is violated by the initial state` |
| `ind_global_4x1ctl_r2_J3_noconflict.cfg` (review M5) | as `ind_global_4x1ctl_r2_J3_safety`, `NoConflict` alone | `NoConflict` fails | `Invariant NoConflict is violated by the initial state`, 41 s |
| `ind_msg_1x4ctl_r2_noconflict.cfg` (M5) | as `ind_msg_1x4ctl_r2`, `NoConflict` alone | `NoConflict` fails | `Invariant NoConflict is violated by the initial state`, 2 s |
| `ind_local_nodec_J2_r3_v2_unsafe.cfg` (M6) | decision-erased local model, three rounds, `UNSAFE_UNLOCK = TRUE`, `UNLOCK_ENABLED = FALSE` | CTI | `Invariant J2 is violated`, 1 min 7 s: locked on `(v1, 0)` in round 1, the validator prevotes `v2` with no certificate |
| `ind_global_1x1e_r2_J3_anybyz_mutant.cfg` (I1, **must fail**) | `HonestPrecommitAndLock <- MutPrecommitAndLock` (Warp count only); every Byzantine subset | CTI | `Invariant J3 is violated`, 15 s: `w1` prevoted `v1` in round 0 and no Byzantine record is present; it precommits `v1` with no prevote QC |
| `ind_global_2x1e_r1_J3_anybyz_mutant.cfg` (I1, **must fail**) | same mutant, the reviewer's roster | CTI | `Invariant J3 is violated`, 9 s |
| `ind_local_J3_r2_v2_mutant.cfg` (re-review N5, **must fail**) | local model (Rounds = {0, 1}, 2 values) with `HonestPrecommitAndLock <- MutPrecommitAndLock` | CTI | `Invariant J3 is violated`, 339,369 distinct at the stop, 32 s (1 worker): `w1` prevoted `v1` in round 0, `qcPV = {}`, and it precommits `v1`. The mutant's guard counts real prevote signers, not the free certificates, so with `Warp = {w1}` `w1`'s own prevote passes it, and J3 catches the precommit without a certificate. |
| `ind_global_2x1e_r1_J3_maxbyz_mutant.cfg` (I1, the blind spot) | same mutant, full Byzantine sets | passes, which is why the full-Byzantine runs are not (2) | `No error has been found`, 863 states: the same count as the protocol's own run |

The three must-fail `*_mutant` configs (two every-subset global, one local)
are kept as controls to re-run on any change to the core or to J. They must
fail; if one passes, the method has lost its sensitivity.

**The control runner (S1 re-review N6, Task 12 of milestone 2).** `formal/tlc/run_s1_controls.sh`
runs every control of this table through `run_core.sh` with `WORKERS=1` and checks its exact
outcome: the 11 must-fail configs must report their named invariant violated (`Error: Invariant
<name> is violated`, non-zero exit) and must not report "No error has been found"; the 4
must-pass configs (the blind spot `ind_global_2x1e_r1_J3_maxbyz_mutant` and the unmutated partners
of the three `*_mutant` configs) must report "No error has been found" with exit 0. It exits
non-zero on any mismatch. Its record on a committed, clean tree is `controls.out` (this
directory; its header names the commit). *(2026-11-30: section 12.4 adds 5 must-fail and 5
must-pass controls, so the runner now has 16 must-fail and 9 must-pass, 25 in all.)* CI runs it in `.github/workflows/witness.yml`, job
`s1-controls`, with the same sha256-checked tla2tools v1.7.4.
The other half of the over-the-bound control, "J stays inductive while (3)
fails", now rests on the local model (Argued decomposition) only (5.3).
Inductiveness does not use the fault bound; only obligation (3) does.

## 6. Written argument (Argued)

*(2026-11-30: `proof.md` writes this argument out step by step: every action, every
conjunct, with lemmas L1 to L9. Its label is **Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30)**; promotion to "reviewed proof within assumptions" awaits the owner; see section 12. The sketch below is
the earlier record.)*

Every finite `Rounds ⊆ Nat` (for `Rounds = Nat`, see the Argued route under H1′ in
`proof-p08.md`), any roster, any Byzantine set for (2); any roster with
`DisjunctiveFaultBound` for (3). Not mechanised; section 8 says what a TLAPS
proof needs. Notation: `QC(r, x)` is `HasPrevoteQC(r, x)`; "own" messages of
`n` are those with `m.s = n`.

### 6.1 Inductiveness (obligation 2), case split by action

Monotonicity first: every action adds messages and removes none, so every
signer set grows and every certificate that held still holds. J reads the
certificates only positively, so every conjunct whose other ingredients are
unchanged stays true. Only the following cases change something else.

- **`HonestPrevoteValue(n, v, vr)`**, `r = curRound[n]`, step PROPOSE, lock
  known, no own prevote in `r`.
  - `Inv_SingleSlotUniqueness`: the guard says there is no own prevote in `r`.
  - `Inv_RoundDiscipline`: `rMaxSigned' = max(r, rMaxSigned) ≤ curRound`; the
    new message has round `r ≤ rMaxSigned'`; step becomes PREVOTE.
  - `Inv_PrevoteRespectsPriorPrecommit`, new pairs: an own precommit for
    `u ≠ v` in `r0 < r`. Round discipline in PROPOSE with a known lock puts
    every own message below `r`. Three cases by the disjunct taken.
    - Unlocked (`(Nil, -1)`): `Inv_LockMaxPrecommit` gives every own value
      precommit a round `≤ -1`, so there is none.
    - Locked on `(v, rl)`: `Inv_LockProvenance` gives an own precommit for `v`
      in `rl` (so `rl < r` by round discipline) and `QC(rl, v)`.
      `Inv_LockMaxPrecommit` gives `r0 ≤ rl`. Witness `rl ∈ [r0, r)`.
    - Unlock proof: `lockedRound ≤ vr < r` and `QC(vr, v)`, with
      `r0 ≤ lockedRound` by `Inv_LockMaxPrecommit`. Witness `vr`.
    - (`UNSAFE_UNLOCK` would add a fourth case with no witness: the control's
      CTI.)
  - `Inv_ProofHist`: the new entry is `-1`, or the unlock proof's `vr < r`
    with `QC(vr, v)`, and the own prevote in `r` is now `v`.
- **`HonestPrevoteNil(n)`**: single slot and round discipline as above. The
  proof entry for `r` was `-1` (by `Inv_ProofHist`, since there was no own
  prevote in `r`) and is unchanged; a Nil prevote is not a value prevote.
- **`HonestPrecommitAndLock(n, v)`**, `r = curRound[n]`, guard `QC(r, v)`.
  - `Inv_PrecommitJustified` and `Inv_LockProvenance`: the new precommit and
    the new lock `(v, r)` have `QC(r, v)`.
  - `Inv_LockMaxPrecommit`: own messages have rounds `≤ rMaxSigned ≤ r`.
  - `Inv_PrevoteRespectsPriorPrecommit`: a new pair needs an own prevote in a
    round above `r`; there is none (rounds `≤ rMaxSigned ≤ curRound = r`).
  - Single slot (guard), round discipline (step becomes PRECOMMIT).
- **`HonestPrecommitNil(n)`**: single slot and round discipline only.
- **`HonestAdvanceRound(n, rNext)`**: `rNext > curRound ≥ rMaxSigned ≥` every
  own round, so round discipline holds in the new PROPOSE step.
- **`HonestDecide(n, r, v)`**: `Inv_DecideProvenance` from the guard.
- **`CrashToQuarantine(n)`**: lock `(LockedUnknown, -2)`; the lock conjuncts
  and the PROPOSE clause of round discipline are vacuous for `n`.
- **`ResumeIncompleteHeight(n, rResume)`**: the lock becomes the own value
  precommit of highest round (unique by single slot), or `(Nil, -1)` when
  there is none. Then `Inv_LockProvenance` holds with
  `Inv_PrecommitJustified`, `Inv_LockMaxPrecommit` holds by maximality, and
  round discipline holds because `curRound' = rResume > rMaxSigned`.
- **Byzantine actions**: monotonicity alone.

### 6.2 J ⇒ NoConflict (obligation 3)

Let axis `A` satisfy `|Byzantine ∩ A| ≤ f_A`. Write `n = n_A`, `f = f_A`,
`Q = Q_A`. Since `f = ⌊(n − 1)/3⌋`, `n ≥ 3f + 1`.

- **(a) Intersection.** Two signer sets with at least `Q` members on `A` share
  at least `2Q − n = n − 2f ≥ f + 1` members of `A`, so at least one honest one
  (§2.1).
- **(b) A precommit QC has an honest precommitter on `A`**, since
  `Q = n − f ≥ f + 1`. By `Inv_PrecommitJustified`, `QC(r0, v)` holds.
- **(c) Barrier.** Suppose a precommit QC for `v` in `r0`, and
  `R = { r ≥ r0 : QC(r, w) }` nonempty for some `w ≠ v`. Let `r1 = min R`.
  - If `r1 = r0`: the prevote quorums of `QC(r0, v)` (from (b)) and
    `QC(r0, w)` share an honest validator on `A` by (a). It would hold two
    prevotes in `r0`, against single slot.
  - If `r1 > r0`: the precommit quorum for `v` in `r0` and the prevote quorum
    for `w` in `r1` share an honest `h` on `A` by (a). `h` precommitted `v` in
    `r0` and prevoted `w` in `r1`, so `Inv_PrevoteRespectsPriorPrecommit` gives
    `QC(vr, w)` with `r0 ≤ vr < r1`. `vr = r0` is the previous case, and
    `r0 < vr < r1` contradicts minimality.

  So there is no prevote QC for `w ≠ v` in any round `≥ r0`. By (b) there is
  no precommit QC for `w` there either. This is `Inv_QuorumBarrier`.
- **(d) NoConflict and Agreement.** Two precommit QCs for `v ≠ w` in rounds
  `r1 ≤ r2` contradict (c) with `r0 = r1`. `Inv_DecideProvenance` gives each
  decided value a precommit QC, so two decided values are equal.

The minimal-round step is where the lock rule enters: quorum intersection
gives an honest `h` in both certificates, and `Inv_PrevoteRespectsPriorPrecommit`
is what stops `h` from contributing to the later one without a certificate
between them. Its inductiveness (6.1) is the protocol content. Intersection
alone does not give it: the CTIs of J0 and J1 (5.1) are states where it is
broken by lock variables or round discipline that J0 and J1 leave
unconstrained.

## 7. Status (repository labels)

*(2026-11-30: superseded by section 12, which adds a written proof of all three
obligations, `proof.md`. The table below is the status before that proof and is kept as
the record.)*

*(Revised after the review of 2026-11-29.)* "Model-checked (complete)" for an
inductiveness run means that TLC enumerated every `TypeOK ∧ J` state of the
stated constants and checked every successor. It does not mean every
reachable state (review M3).

| Obligation | Status | Constants (exactly these) |
|---|---|---|
| (1) `Init ⇒ J` | Immediate by inspection, for any constants. Also **Model-checked (complete)** at 4 × 4, Regimes 1 to 3, Rounds = {0, 1, 2}, 2 values (one state each), and in the local model with every certificate set (Rounds = {0, 1, 2}, 3 values). | as stated |
| (2) J inductive, local model | **J3 Model-checked (complete)**: Rounds = {0, 1}, 2 values. **J2 Model-checked (complete) in the decision-erased local model**: Rounds = {0, 1, 2}, 2 and 3 values. From J2 erased to J3: the decision part, **Argued** (section 3). **J3 at Rounds = {0, 1} with 3 values: no result.** Rounds = {0, 1, 2, 3}: **no result** (time cap). From one validator to every roster and Byzantine set: the decomposition, **Argued** (section 3). | Rounds = {0, 1} or {0, 1, 2}; 2 or 3 values, as listed |
| (2) J inductive, global literal (every Byzantine subset, or none) | **Model-checked (complete)** for 1 + 1 with no Byzantine validator (Rounds = {0, 1}), 1 + 1 `{e1}` (Rounds = {0, 1}) and 2 + 1 `{e1}` (Rounds = {0}, MaxRound 0). Also 1 + 1 `{e1}` at Rounds = {0, 1, 2} (MaxRound 2; 13,194,720 states). 2 + 1 `{e1}` at MaxRound 1: **no result** (time cap). The full-Byzantine global runs are **not** checks of (2) (section 4). | as listed |
| (2) unbounded rounds, any roster | **Argued** (6.1). | — |
| (3) `J ⇒ NoConflict` | **Model-checked (complete) under the full-Byzantine reduction**; the reduction is sound for (3) and **Argued** (section 4). On the J-states: 1 + 1 and 2 + 1 at Rounds = {0, 1}. At the message level: 4 + 1 `{w4}` and 1 + 4 `{w1, e4}` at Rounds = {0} and {0, 1}; 4 × 4 Regimes 1 and 2 at Rounds = {0} only. Controls with both axes over the bound fail. | as listed |
| (3) any roster, unbounded rounds | **Argued** (6.2). | — |

So J is not "Proved", and no TLC result here is a result for unbounded rounds
or for 4 × 4 across rounds. Against §2.4 of the maths document, two things
are new. First, a candidate whose inductiveness check is not bounded by
reachable depth. It is complete for one validator at the constants above,
with every roster covered only through the Argued decomposition. Second, a
written argument (Argued, not machine-checked) for all three obligations at
unbounded rounds, which a TLAPS
run could check.

## 8. What a TLAPS proof of the same obligations needs

- **Assumptions the core does not state.** `Rounds ⊆ Nat` (for `<`, the
  maximum in `ResumeIncompleteHeight` and the minimum in 6.2) and
  `IsFiniteSet(Rounds)`. `CoreAssumptions` has `IsFiniteSet(Warp)` and
  `IsFiniteSet(Weft)`, which give finiteness of every signer set.
- **Lemmas.**
  - *QC monotonicity*: more messages imply every certificate that held still
    holds (`FS_Subset` from `FiniteSetTheorems`).
  - *OwnPrevote / OwnPrecommit under single slot*: the CHOOSE picks the unique
    record; adding an own record in an empty slot makes the CHOOSE return it
    and leaves other slots unchanged.
  - *Resume maximum*: a nonempty finite set of rounds has a maximum, and the
    record there is unique.
  - *Intersection*: `|S1 ∩ S2 ∩ A| ≥ |S1 ∩ A| + |S2 ∩ A| − |A|`
    (`FS_Union`, `FS_Intersection`). With `f = (n − 1) \div 3` this gives
    `2(n − f) − n ≥ f + 1` and `n − f ≥ f + 1`, integer facts for the SMT
    backend.
  - *Minimum*: a nonempty finite set of naturals has a least element (finite
    set induction, or well-founded induction on `Nat`).
- **(2) as a case split.** One step per disjunct of `Next` (eleven, plus
  stuttering), each with one step per conjunct of J (nine). About 100 leaf
  obligations. Most close by `UNCHANGED` and monotonicity. The
  non-trivial ones are listed in 6.1: `HonestPrevoteValue` ×
  `Inv_PrevoteRespectsPriorPrecommit` (three subcases) and × `Inv_ProofHist`;
  `HonestPrecommitAndLock` × lock provenance, lock maximality and
  prevote-respects; `ResumeIncompleteHeight` × lock provenance, maximality and
  round discipline; `HonestAdvanceRound` × round discipline.
- **(3)** as in 6.2: intersection lemma, the honest-precommitter lemma, then
  the minimum of `R` and the two cases.
- **Temporal wrap-up.** `Spec ⇒ □J` by the `Inv1` rule from (1) and (2), then
  `□J ∧ DisjunctiveFaultBound ⇒ □NoConflict` from (3) (PTL).

## 9. Rounds: is there a cutoff?

*(2026-11-30: `proof.md` section 9 now states a compression argument with a bound of 13
rounds and 7 values for the local model, **Argued**. A cutoff that TLC can instantiate stays
**Open**. The written proof does not need a cutoff. The text below is the earlier record.)*

**Open.** J and `Next` use rounds only through `=`, `<`, `≤`, `>`, the sentinels
`-1` and `-2`, membership in `Rounds` and a maximum (`IF r > @`). There is no
successor arithmetic (`r + 1`) anywhere. So the system is invariant under
order-preserving renamings of rounds, which is the first condition of a
data-independence (small-model) argument. The second condition is a
compression lemma: a CTI at many rounds yields a CTI at few rounds. Deleting
a validator's messages, certificates and proof entries at rounds that no
relevant conjunct instance depends on would have to keep J, keep the action
enabled and keep the failure. A local CTI depends on a bounded set of rounds:
`curRound`, the lock round, the action's round parameter, the rounds of the
messages in the failing instance, the highest own value precommit (for
`ResumeIncompleteHeight`), and one witness round for each kept pair that
`Inv_PrevoteRespectsPriorPrecommit` constrains. That suggests a cutoff. But
the bound has not been derived: the witness rounds that kept pairs need could
add rounds, and it is not established whether three rounds reach it.
Without that lemma each TLC result holds for the constants listed in §7 only.
The written argument of 6.1 (Argued) needs no cutoff.

## 10. Review of 2026-11-29: dispositions

The review is in `.superpowers/sdd/2026-11-29-rust-witness-m2/s1-review.md`:
0 Critical, 2 Important, 9 Minor. Each finding and what was done:

- **I1** (full-Byzantine global runs are not (2)). Fixed: section 4 rewritten,
  5.3 relabelled, every-subset runs added, and the reviewer's mutant kept as
  permanent controls that must fail (5.6).
- **I2** (maths document overstated (2)). Fixed: §2.4 and the O3 row now carry
  the qualifiers of section 7.
- **M1** (the citation of a config that does not exist). Removed with the
  section 4 rewrite.
- **M2** (the "≤" over constants relied on an unwritten embedding). The
  constants are now stated exactly (5.2, section 7). The embedding argument is
  not written.
- **M3** (the label wording does not describe an inductiveness run). The
  meaning is stated in section 7 and in the maths document's §2.4 entry. The
  label table at the top of the maths document is shared with other work and
  is not changed here.
- **M4** (the (3) results rest on the Argued reduction). The qualifier was
  added in 5.5, section 7 and the maths document.
- **M5** (`NoConflict` never shown failing). Added as `*_noconflict` controls
  (5.6).
- **M6** (no control for the decision-erased model). Added as
  `ind_local_nodec_J2_r3_v2_unsafe.cfg` (5.6).
- **M7** (provenance of the logs). J0 and J2 were re-run against the committed
  modules (5.1). The r4 timeout log predates the generator change. It is a
  record of no result, and its replacement would not fit the cap either (5.2).
- **M8** (dead definitions). Removed: the partition operators and
  `LocNextNoDecOneStep`, which no run used.
- **M9** ((1) at 4 × 4 adds nothing over inspection). Said so in 5.4; the
  label stays.

The reviewer counted 8 Minor findings in its summary line and listed 9 (M1 to
M9). All nine are addressed above.

**Re-review of 2026-11-29** (`s1-rereview.md`, APPROVE, 8 Minor findings):

- N1: the one-honest-validator limit of the literal runs is stated in 5.3.
- N2: the worker counts are stated in the header, with the log index in
  section 11.
- N3: §9 is reworded.
- N4: the 5.1 numbers are now those of the committed logs.
- N5: a local mutant control was added (5.6).
- N7: "written argument (Argued, not machine-checked)" replaces "written
  proof".
- N6 (automatic runner for the controls) and N8 (`.claude/state.json`) are
  handled outside this work package: in milestone 2 Task 12, by
  `formal/tlc/run_s1_controls.sh` (record `controls.out`, CI job `s1-controls`) and by the S1
  status decision and the rejected all-Byzantine approach in `.claude/state.json`.

## 11. Log index

`run_core.sh` copies the config to `run.cfg`, so no log names its config. The
link is by file name, recorded here with the sha256 (first 16 hex digits) of
each config as committed. The logs are not rewritten.

| Log | Config | Module | Workers | Config sha256 |
|---|---|---|---|---|
| `ind_global_1x1_r2_J3.log` | `ind_global_1x1_r2_J3.cfg` | `WovenP2_Inductive.tla` | 2 | `8092fde08751713f` |
| `ind_global_1x1_r2_J3_safety.log` | `ind_global_1x1_r2_J3_safety.cfg` | `WovenP2_Inductive.tla` | 2 | `f5a53f1926cea7ae` |
| `ind_global_1x1e_r2_J3_anybyz.log` | `ind_global_1x1e_r2_J3_anybyz.cfg` | `WovenP2_Inductive.tla` | 1 | `a8a56e30e1c6f5d1` |
| `ind_global_1x1e_r2_J3_anybyz_mutant.log` | `ind_global_1x1e_r2_J3_anybyz_mutant.cfg` | `WovenP2_Inductive.tla` | 1 | `d279baee0a8924e6` |
| `ind_global_1x1e_r3_J3_anybyz.log` | `ind_global_1x1e_r3_J3_anybyz.cfg` | `WovenP2_Inductive.tla` | 1 | `5965ac7901a90f9f` |
| `ind_global_2x1e_r1_J3_anybyz.log` | `ind_global_2x1e_r1_J3_anybyz.cfg` | `WovenP2_Inductive.tla` | 2 | `837c6570d8943bb4` |
| `ind_global_2x1e_r1_J3_anybyz_mutant.log` | `ind_global_2x1e_r1_J3_anybyz_mutant.cfg` | `WovenP2_Inductive.tla` | 1 | `2388ce76ed810704` |
| `ind_global_2x1e_r1_J3_maxbyz.log` | `ind_global_2x1e_r1_J3_maxbyz.cfg` | `WovenP2_Inductive.tla` | 2 | `d9e99204e2876eca` |
| `ind_global_2x1e_r1_J3_maxbyz_mutant.log` | `ind_global_2x1e_r1_J3_maxbyz_mutant.cfg` | `WovenP2_Inductive.tla` | 1 | `c2b0169ec920ca83` |
| `ind_global_2x1e_r2_J3.log` | `ind_global_2x1e_r2_J3.cfg` | `WovenP2_Inductive.tla` | 2 | `0cab47d53c7894fa` |
| `ind_global_2x1e_r2_J3_anybyz_timeout.log` | `ind_global_2x1e_r2_J3_anybyz.cfg` | `WovenP2_Inductive.tla` | 1 | `d2e43ef488ef4a80` |
| `ind_global_2x1e_r2_J3_safety.log` | `ind_global_2x1e_r2_J3_safety.cfg` | `WovenP2_Inductive.tla` | 2 | `b1614e3d048bb4e5` |
| `ind_global_2x1e_r3_J3_stopped.log` | `ind_global_2x1e_r3_J3.cfg` | `WovenP2_Inductive.tla` | 2 | `3c36ab8b5d830e05` |
| `ind_global_4x1ctl_r2_J3.log` | `ind_global_4x1ctl_r2_J3.cfg` | `WovenP2_Inductive.tla` | 2 | `096ed0f8999b5bf2` |
| `ind_global_4x1ctl_r2_J3_noconflict.log` | `ind_global_4x1ctl_r2_J3_noconflict.cfg` | `WovenP2_Inductive.tla` | 1 | `e330464cf7598eab` |
| `ind_global_4x1ctl_r2_J3_safety.log` | `ind_global_4x1ctl_r2_J3_safety.cfg` | `WovenP2_Inductive.tla` | 2 | `5a2dd76c0de9110b` |
| `ind_init_4x4_reg1_r3_Init.log` | `ind_init_4x4_reg1_r3_Init.cfg` | `WovenP2_Inductive.tla` | 2 | `e494e72549066dec` |
| `ind_init_4x4_reg1_r3_InitMaxByz.log` | `ind_init_4x4_reg1_r3_InitMaxByz.cfg` | `WovenP2_Inductive.tla` | 2 | `dcda69f56795f4c4` |
| `ind_init_4x4_reg2_r3_Init.log` | `ind_init_4x4_reg2_r3_Init.cfg` | `WovenP2_Inductive.tla` | 2 | `f4a81f805ddf4e12` |
| `ind_init_4x4_reg2_r3_InitMaxByz.log` | `ind_init_4x4_reg2_r3_InitMaxByz.cfg` | `WovenP2_Inductive.tla` | 2 | `a03eb535ed2a0f54` |
| `ind_init_4x4_reg3_r3_Init.log` | `ind_init_4x4_reg3_r3_Init.cfg` | `WovenP2_Inductive.tla` | 2 | `7a7434281fcf3a40` |
| `ind_init_4x4_reg3_r3_InitMaxByz.log` | `ind_init_4x4_reg3_r3_InitMaxByz.cfg` | `WovenP2_Inductive.tla` | 2 | `09ff69d92517bb2f` |
| `ind_local_J0_r2_v2.log` | `ind_local_J0_r2_v2.cfg` | `WovenP2_InductiveLocal.tla` | 1 | `740e72534ef32e3e` |
| `ind_local_J1_r2_v2.log` | `ind_local_J1_r2_v2.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `c56f49bde71293cd` |
| `ind_local_J2_r2_v2.log` | `ind_local_J2_r2_v2.cfg` | `WovenP2_InductiveLocal.tla` | 1 | `3dd3d53c25f2f2a3` |
| `ind_local_J3_r2_v2.log` | `ind_local_J3_r2_v2.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `7fbf0abe1896136c` |
| `ind_local_J3_r2_v2_mutant.log` | `ind_local_J3_r2_v2_mutant.cfg` | `WovenP2_InductiveLocal.tla` | 1 | `322fbf398e3746b1` |
| `ind_local_J3_r2_v2_override.log` | `ind_local_J3_r2_v2_override.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `d7c50ff4e8ae3a4a` |
| `ind_local_J3_r2_v2_unsafe.log` | `ind_local_J3_r2_v2_unsafe.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `3cf538115ae75168` |
| `ind_local_init_r3_v3.log` | `ind_local_init_r3_v3.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `e6ecd64bd59f727c` |
| `ind_local_nodec_J2_r3_v2.log` | `ind_local_nodec_J2_r3_v2.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `f1d64a9f0e71d9b1` |
| `ind_local_nodec_J2_r3_v2_unsafe.log` | `ind_local_nodec_J2_r3_v2_unsafe.cfg` | `WovenP2_InductiveLocal.tla` | 1 | `11c18922d38c5d1f` |
| `ind_local_nodec_J2_r3_v3.log` | `ind_local_nodec_J2_r3_v3.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `a2a23d6ae05e7b18` |
| `ind_local_nodec_J2_r4_v2_timeout_gen1.log` | `ind_local_nodec_J2_r4_v2.cfg` | `WovenP2_InductiveLocal.tla` | 2 | `5cf3dd9050e4f553` |
| `ind_msg_1x4_r1.log` | `ind_msg_1x4_r1.cfg` | `WovenP2_Inductive.tla` | 2 | `c1057fb21755582e` |
| `ind_msg_1x4_r2.log` | `ind_msg_1x4_r2.cfg` | `WovenP2_Inductive.tla` | 2 | `6f48e6d301536010` |
| `ind_msg_1x4ctl_r1.log` | `ind_msg_1x4ctl_r1.cfg` | `WovenP2_Inductive.tla` | 2 | `eeb516d6e15e26d8` |
| `ind_msg_1x4ctl_r2.log` | `ind_msg_1x4ctl_r2.cfg` | `WovenP2_Inductive.tla` | 2 | `ce16732ce5507ffe` |
| `ind_msg_1x4ctl_r2_noconflict.log` | `ind_msg_1x4ctl_r2_noconflict.cfg` | `WovenP2_Inductive.tla` | 1 | `ea0102e28263ed05` |
| `ind_msg_4x1_r1.log` | `ind_msg_4x1_r1.cfg` | `WovenP2_Inductive.tla` | 2 | `4aedf184f9a393d3` |
| `ind_msg_4x1_r2.log` | `ind_msg_4x1_r2.cfg` | `WovenP2_Inductive.tla` | 2 | `5c3205e981023dd3` |
| `ind_msg_4x4reg1_r1.log` | `ind_msg_4x4reg1_r1.cfg` | `WovenP2_Inductive.tla` | 2 | `1684712a62453c27` |
| `ind_msg_4x4reg2_r1.log` | `ind_msg_4x4reg2_r1.cfg` | `WovenP2_Inductive.tla` | 2 | `6990112410efb28a` |
| `ind_msg_4x4reg3_r1.log` | `ind_msg_4x4reg3_r1.cfg` | `WovenP2_Inductive.tla` | 2 | `e43f93a7f01c5bca` |
| `ind_erased_1x1_r3_J2_timeout.log` | `ind_erased_1x1_r3_J2.cfg` | `WovenP2_InductiveErased.tla` | 1 | `899e42c1a2249f84` |
| `ind_erased_1x1e_r2_J2.log` | `ind_erased_1x1e_r2_J2.cfg` | `WovenP2_InductiveErased.tla` | 1 | `3dcc975a43c62a42` |
| `ind_erased_1x1e_r2_J2_mutant.log` | `ind_erased_1x1e_r2_J2_mutant.cfg` | `WovenP2_InductiveErased.tla` | 1 | `8b5f746cbe7b1b68` |
| `ind_erased_1x1e_r2_J2_norule.log` | `ind_erased_1x1e_r2_J2_norule.cfg` | `WovenP2_InductiveErased.tla` | 1 | `42c238a7428847b7` |
| `ind_erased_1x1e_r2_J2_unsafe.log` | `ind_erased_1x1e_r2_J2_unsafe.cfg` | `WovenP2_InductiveErased.tla` | 1 | `4fa12ce15f5ce5a4` |
| `ind_erased_2x1e_r1_J2.log` | `ind_erased_2x1e_r1_J2.cfg` | `WovenP2_InductiveErased.tla` | 1 | `e4a87bd4937c4432` |
| `ind_erased_2x1e_r1_J2_mutant.log` | `ind_erased_2x1e_r1_J2_mutant.cfg` | `WovenP2_InductiveErased.tla` | 1 | `d5a1b05ef9dbf002` |
| `ind_erased_2x1e_r2_J2.log` | `ind_erased_2x1e_r2_J2.cfg` | `WovenP2_InductiveErased.tla` | 1 | `b9a4d8ac3d59406f` |
| `ind_erased_2x1e_r2_J2_mutant.log` | `ind_erased_2x1e_r2_J2_mutant.cfg` | `WovenP2_InductiveErased.tla` | 1 | `715e6192a7e2f12f` |
| `ind_erased_2x1e_r2_J2_norule.log` | `ind_erased_2x1e_r2_J2_norule.cfg` | `WovenP2_InductiveErased.tla` | 1 | `41d4a877b78c0d21` |
| `ind_erased_2x1e_r2_J2_unsafe.log` | `ind_erased_2x1e_r2_J2_unsafe.cfg` | `WovenP2_InductiveErased.tla` | 1 | `daa8696f3abc5fbe` |
| `ind_lemma_const_4x4reg1.log` | `ind_lemma_const_4x4reg1.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `f09393991057d2fb` |
| `ind_lemma_const_4x4reg2.log` | `ind_lemma_const_4x4reg2.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `4834ea5033cc610b` |
| `ind_lemma_const_4x4reg3_unbounded.log` | `ind_lemma_const_4x4reg3_unbounded.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `ec857cddb2d08f88` |
| `ind_lemma_const_7x4.log` | `ind_lemma_const_7x4.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `b083694e1831cd2d` |
| `ind_lemma_frame_1x1_r2.log` | `ind_lemma_frame_1x1_r2.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `989de4578bb6e055` |
| `ind_lemma_frame_1x1e_r2_dump.log` | `ind_lemma_frame_1x1e_r2_dump.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `f387d948e2d5225b` |
| `ind_lemma_frame_2x1e_r1_anybyz.log` | `ind_lemma_frame_2x1e_r1_anybyz.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `83ccef2b04768b96` |
| `ind_lemma_resume_1x1e_r4.log` | `ind_lemma_resume_1x1e_r4.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `c09f634c652d6bc7` |
| `ind_lemma_slots_1x1e_r4.log` | `ind_lemma_slots_1x1e_r4.cfg` | `WovenP2_InductiveLemmas.tla` | 1 | `3966ccd821f8c5eb` |

## 12. Written proof and the N1 runs (2026-11-30)

### 12.1 The proof

`proof.md` writes out the three obligations for arbitrary constants:

- Theorem 1 (`Init ⇒ J`);
- Theorem 2 (`J ∧ [Next]_vars ⇒ J′`), case by case over the eleven Core actions and the
  nine conjuncts;
- Theorem 3 (`J ∧ DisjunctiveFaultBound ⇒ NoConflict ∧ Inv_QuorumBarrier ∧
  Inv_Agreement`);
- Theorem 4 (`Spec ⇒ □J`, and safety in every reachable state).

Every case is written out, with lemmas L1 to L9. **Label: Argued (written, not
machine-checked), independently reviewed (one review, 2026-11-30)**; promotion to "reviewed proof within assumptions" awaits the owner.
It was first labelled Proved in the repository's sense: a complete written argument. No TLAPS run exists.

The review is `.superpowers/sdd/2026-11-29-m2-1-acceptance-closure/s1-proof-review.md`. Its
verdict was VALID, with 0 Critical, 1 Important and 9 Minor findings. Dispositions:

- **I-1** (TLC evidence cited before it existed). Every cited run now has a committed log and
  a filled row (12.2, 12.3). The two 2 + 1 MaxRound 1 must-fail controls have final logs that
  report the violation after the initial states were complete.
- **M1, M2, M3, M5.** Fixed in `proof.md`. M2 adds a note that H1's finiteness is stronger
  than the proof needs; the theorems stay stated for finite `Rounds`.
- **M6, M7.** Relabelled **Argued** in 12.5.
- **M4, M8.** Cosmetic and implicit-typing points; not changed.
- **M9.** The `Byzantine = {}` frame run has a result (12.2), but `proof.md` does not cite it.

Assumptions beyond the core's `ASSUME`:

- H1: `Rounds` is a finite set of naturals, and `0 ∈ Rounds` for Theorem 1. The core does
  not state H1, but every config satisfies it.
- H2: `UNSAFE_UNLOCK = FALSE`.

Nothing is assumed about the roster, the Byzantine set, `Values`, `UNLOCK_ENABLED`,
`CRASH_ENABLED` or `DUMP_BYZ`, except that Theorem 3 needs the disjunctive bound.

What the proof adds to the argument of section 6:

- the frame lemma L4 and the locality and positivity lemma L5. They are what lets the case
  split look only at the acting validator, and they are the two main steps of the
  decomposition of section 3;
- C1 (`TypeOK`) is proved in every case;
- the order of the cases: C3′ comes before every use of `OwnPrevote` in the successor;
- the sentinel arithmetic (`-1, -2 ∉ Rounds`) is used explicitly. It is where H1 enters.

Two observations:

- **A3 (`HonestPrecommitAndLock`) does not use its lock-rule disjunct for J.** The guard
  `QC(r, v)` and the round discipline suffice. The probe below confirms this at its
  constants.
- **The lock rule matters in one cell, A1 × C5:** case D1 is excluded by C7, and D2 and D3
  each supply a witness round.

### 12.2 Lemma checks (supporting evidence, bounded)

Module `WovenP2_InductiveLemmas.tla`, every run `WORKERS=1`, `nice -n 19`. Every row below has a
committed log, and every run finished (the must-fail control with its expected failure).

| Config | Lemma | Constants | TLC result | States |
|---|---|---|---|---|
| `ind_lemma_const_4x4reg1.cfg` | L1, L6, L7, L8 | 4 × 4, `{w1, e1}` | `No error has been found` | 1 (constant level; 8 s) |
| `ind_lemma_const_4x4reg2.cfg` | same | 4 × 4, `{w1, w2, e1}` | `No error has been found` | 1 (7 s) |
| `ind_lemma_const_7x4.cfg` | same | 7 + 4, `{w1, w2, e1, e2}`: Warp within (f = 2), Weft over | `No error has been found` | 1 (constant level; 10 s) |
| `ind_lemma_const_4x4reg3_unbounded.cfg` (**must fail**) | L7 without the bound hypothesis | 4 × 4 Regime 3 | `Error: The invariant of L7_Unbounded is equal to FALSE` | — |
| `ind_lemma_slots_1x1e_r4.cfg` | L2 | one validator, Rounds = {0, 1, 2, 3}, 2 values, every single-slot prevote and precommit set | `No error has been found` | 65,536 |
| `ind_lemma_resume_1x1e_r4.cfg` | L3, action property on the real action | same | `No error has been found` | 327,680 |
| `ind_lemma_frame_2x1e_r1_anybyz.cfg` | L4, action property, with `J3` | 2 + 1 `{e1}`, every subset, Rounds = {0} | `No error has been found` | 10,480 |
| `ind_lemma_frame_1x1_r2.cfg` | L4, with `J3` | 1 + 1, no Byzantine validator, Rounds = {0, 1} | `No error has been found` | 150,633 |
| `ind_lemma_frame_1x1e_r2_dump.cfg` | L4, with `J3`, `DUMP_BYZ = TRUE` (A11) | 1 + 1 `{e1}`, every subset, Rounds = {0, 1} | `No error has been found` | 78,344 |

TLC really evaluates the two action properties. A scratch run with `[][~FrameOK]_vars` and
one with a false Resume property both reported `Action property … is violated`. Those
scratch modules are not committed.

### 12.3 Caveat N1: two honest validators beyond MaxRound 0

The literal 2 + 1 `{e1}` run at MaxRound 1 stopped at the cap while TLC was still
generating initial states (5.3). The domain is too large: it has every subset of Byzantine
prevotes and precommits, and every decision vector. **Lemma E** (`proof.md` section 4,
Argued (written), independently reviewed) shows that obligation (2) for `J2` is equivalent to the same check from the
states with `decided = Nil` and `byzPrecommits = {}`, under `Next` without `HonestDecide`
and `ByzantinePrecommit` (`DUMP_BYZ = FALSE`). C9 then follows from case A6.

The `ind_erased_*` configs run exactly that. Initial predicate `IndInitErased_J2`: every
subset of Byzantine prevotes, honest state exact for `TypeOK ∧ J2` with the erased
components. Next-state relation `NextErased`. Invariants `J2` and `Erased`. They are
literal checks of the Lemma E hypothesis: nothing honest is reduced, and the Byzantine
prevotes range over every subset.

All runs: `WORKERS=1`, `nice -n 19`, `timeout 3600`, crash and resume on, `HonestSymmetry`.
Every complete run ends at depth 1 with an empty queue.

| Config | Roster, Byzantine | Honest | Rounds | What it checks | TLC result | Distinct states | Time |
|---|---|---|---|---|---|---|---|
| `ind_erased_2x1e_r2_J2.cfg` | 2 + 1 `{e1}`, every prevote subset | `w1`, `w2` | {0, 1} (MaxRound 1) | (2) via Lemma E | `No error has been found` | 879,318 (7,035,248 generated) | 3 min 36 s (first run 3 min 42 s, same counts) |
| `ind_erased_1x1_r3_J2.cfg` | 1 + 1, none | `w1`, `e1` | {0, 1, 2} (MaxRound 2) | (2) via Lemma E | **No result**: stopped by the 60-minute cap (`exit=124`). The log `ind_erased_1x1_r3_J2_timeout.log` holds only the exit line, because the output buffered in the log pipeline was lost when `timeout` stopped the run, so it does not show how far TLC got | — | 60 min |
| `ind_erased_2x1e_r1_J2.cfg` | 2 + 1 `{e1}` | `w1`, `w2` | {0} | (2) via Lemma E | `No error has been found` | 2,774 | 1 s |
| `ind_erased_1x1e_r2_J2.cfg` | 1 + 1 `{e1}` | `w1` | {0, 1} | (2) via Lemma E | `No error has been found` | 4,690 | 1 s |
| `ind_erased_1x1e_r2_J2_norule.cfg` | 1 + 1 `{e1}` | `w1` | {0, 1} | probe of 12.1: precommit without its lock-rule disjunct | `No error has been found` | 4,690 | 1 s |
| `ind_erased_2x1e_r2_J2_norule.cfg` | 2 + 1 `{e1}` | `w1`, `w2` | {0, 1} | same probe | `No error has been found` | 879,318 (7,035,248 generated), the same state set as the protocol's run | 3 min 26 s |

Negative controls (must fail; section 12.4):

| Config | Change | TLC result |
|---|---|---|
| `ind_erased_1x1e_r2_J2_mutant.cfg` | `HonestPrecommitAndLock <- MutPrecommitAndLock` (Warp count only) | `Invariant J2 is violated`, 4,691 distinct at the stop, 1 s |
| `ind_erased_2x1e_r1_J2_mutant.cfg` | same, two honest validators | `Invariant J2 is violated`, 2,775 at the stop, 1 s: `w1` precommits `v1` in round 0 with `w2`'s prevote but no Weft prevote |
| `ind_erased_2x1e_r2_J2_mutant.cfg` | same, the N1 roster at MaxRound 1 | `Invariant J2 is violated` after the initial states were complete (879,319 distinct at the stop), 3 min 8 s |
| `ind_erased_1x1e_r2_J2_unsafe.cfg` | `UNSAFE_UNLOCK = TRUE`, `UNLOCK_ENABLED = FALSE` | `Invariant J2 is violated`, 1 s: locked on `(v1, 0)` in round 1, `w1` prevotes `v2` with no certificate for `v2` |
| `ind_erased_2x1e_r2_J2_unsafe.cfg` | same, the N1 roster at MaxRound 1 | `Invariant J2 is violated` after the initial states were complete (879,319 distinct at the stop), 3 min 4 s |

So N1 is closed at MaxRound 1, with two honest validators and every Byzantine prevote
subset, through Lemma E. Two honest validators at MaxRound 2 have **no result**: the 1 + 1
run without a Byzantine validator reached the 60-minute cap. The literal (unerased) 2 + 1 run at MaxRound 1 still has no
result, and it is no longer needed: by Lemma E the erased check is equivalent.

### 12.4 Controls added to `formal/tlc/run_s1_controls.sh`

Must fail:

- `ind_erased_1x1e_r2_J2_mutant`, `ind_erased_2x1e_r1_J2_mutant` and
  `ind_erased_2x1e_r2_J2_mutant`, all on `J2`;
- `ind_erased_1x1e_r2_J2_unsafe` and `ind_erased_2x1e_r2_J2_unsafe`, both on `J2`.

Must pass:

- `ind_erased_1x1e_r2_J2` and `ind_erased_2x1e_r1_J2`, the partners of the mutants;
- `ind_erased_2x1e_r2_J2`, the N1 result itself;
- `ind_lemma_frame_2x1e_r1_anybyz` (L4) and `ind_lemma_resume_1x1e_r4` (L3).

No control was removed. The constant-level must-fail lemma control
(`ind_lemma_const_4x4reg3_unbounded`) is not in the runner: TLC reports a false constant
invariant as `The invariant of … is equal to FALSE`, which the runner's must-fail pattern
does not match. Its log is committed.

### 12.5 Status (repository labels), before and after

| Obligation | Before (section 7) | After |
|---|---|---|
| (1) `Init ⇒ J` | immediate by inspection; Model-checked (complete) at 4 × 4 | **Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30)** (`proof.md` Theorem 1), under H1 with `0 ∈ Rounds` |
| (2) `J` inductive, every round, roster and Byzantine set | **Argued** (section 6.1); Model-checked (complete) at the constants of section 7 | **Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30)** (`proof.md` Theorem 2, every case written out), under H1 and H2 |
| (2) global literal with two honest validators beyond MaxRound 0 | none with a Byzantine validator (N1); 1 + 1 without one at MaxRound 1 (5.3, correction) | **Model-checked (complete)**, via Lemma E (Argued (written), independently reviewed), for 2 + 1 `{e1}` at MaxRound 1, with every Byzantine prevote subset. The exactness of the generator `IndInitErased_J2` is **Argued** (by inspection, as for every earlier inductiveness run; review M6). 1 + 1 with no Byzantine validator at MaxRound 2: **no result** (time cap) |
| Decision part of the local model (section 3) | Argued | **Argued (written), independently reviewed** for the global model (Lemma E). The local form (the local `QCGrow` on `qcPC` in the role of `ByzantinePrecommit`) is not written out: **Argued** (review M7) |
| Decomposition, local to global (section 3) | Argued | still **Argued**, but no longer load-bearing: Theorem 2 does not use it. Its two main steps are lemmas L4 and L5 (Argued (written), independently reviewed) |
| (3) `J ⇒` safety under the bound | **Argued** (6.2); Model-checked (complete) under the all-Byzantine reduction (Argued) at small constants | **Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30)** (`proof.md` Theorem 3). The all-Byzantine reduction is not used by the proof |
| Safety for every round (`Spec ⇒ □ NoConflict ∧ Inv_QuorumBarrier ∧ Inv_Agreement`) | not claimed | **Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30)** (`proof.md` Theorem 4); recorded; not a project claim per the owner's directive; acceptance is an owner decision |
| Round and value cutoff | Open | compression to 13 rounds and 7 values in the local model, **Argued** (`proof.md` section 9). A cutoff within TLC's reach is **Open** |

The all-Byzantine reduction remains rejected for obligation (2). Lemma E erases the
Byzantine precommits, not the prevotes, and it is a proof about `J2`, which never reads
them except through typing.

### 12.6 Proposed text for `woven-maths-current.md` (for the controller to fold in)

§2.4, first lines (the controller folded this in on 2026-11-30 in reworded form: the maths
document records the written proof as existing and makes no project claim of unbounded
cross-round safety. Recorded; not a project claim per the owner's directive; acceptance is an
owner decision):

> **2.4 Across rounds (Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30); promotion to "reviewed proof within assumptions" awaits the owner; also Model-checked at small constants).**
> - **Cross-round safety for every finite `Rounds ⊆ Nat` (Argued (written, not machine-checked), independently reviewed (one review, 2026-11-30); `probes/s1-induction/proof.md`; recorded; not a project claim per the owner's directive; acceptance is an owner decision).** For
>   every finite `Rounds ⊆ Nat` with `0 ∈ Rounds`, every roster, every Byzantine set and
>   `UNSAFE_UNLOCK = FALSE`, `J = CoreInductiveInv ∧ Inv_ProofHist` satisfies `Init ⇒ J` and
>   `J ∧ [Next]_vars ⇒ J′`, so `Spec ⇒ □J`. Under `DisjunctiveFaultBound`,
>   `J ⇒ NoConflict ∧ Inv_QuorumBarrier ∧ Inv_Agreement`. The proof is written case by case
>   over the eleven Core actions and the nine conjuncts. No TLAPS run exists.
>   `Rounds ⊆ Nat` is not an `ASSUME` of the core.
> - Bounded TLC evidence for the same J: README sections 5 and 12. This includes a check
>   with two honest validators and every Byzantine prevote subset at MaxRound 1, read
>   through an erasure lemma (Argued (written), independently reviewed).

O3 row, first cell after the item number:

> Regimes 1 and 2 at MaxRound = 2 are incomplete in TLC (§2.4). **Induction route: Argued
> (written, not machine-checked), independently reviewed (one review, 2026-11-30)**; promotion to "reviewed proof within assumptions" awaits the owner (`probes/s1-induction/proof.md`):
> - `Init ⇒ J`, `J ∧ [Next]_vars ⇒ J′` and `J ⇒ NoConflict` under the disjunctive bound,
>   for every round, roster and Byzantine set;
> - assumptions: `Rounds` a finite set of naturals containing 0, and `UNSAFE_UNLOCK = FALSE`.
>
> TLC evidence at small constants (README §5 and §12), each run Model-checked (complete) at
> its constants only:
> - J3 in the local model at MaxRound 1;
> - J2 in the decision-erased local model at MaxRound 2;
> - global, every Byzantine subset: 1 + 1 `{e1}` at MaxRound 2;
> - two honest validators: 2 + 1 `{e1}` at MaxRound 1 with every Byzantine prevote subset,
>   via the erasure lemma (Argued (written), independently reviewed), with the generator's exactness Argued;
> - two honest validators at MaxRound 2: no result (60-minute cap).
>
> Round cutoff: Argued at 13 rounds; one within TLC's reach is Open.

Second cell (remaining):

> a TLAPS check of `proof.md`; an `ASSUME Rounds ⊆ Nat` (with `IsFiniteSet(Rounds)` and
> `0 ∈ Rounds`) in a sibling module, never in the core (the H1′ form; independent review of
> 2026-11-30, recorded in `assumptions.md`); a cutoff within TLC's reach; the original criterion (complete
> TLC runs of Regimes 1 and 2 at MaxRound = 2), which is unchanged and still open.

### 12.7 Concerns

- The proof is long and hand-checked. It has one independent review (VALID). A TLAPS run is
  the remaining step to make it machine-checked.
- H1 is outside the spec. A TLAPS proof needs it as an `ASSUME`. Adding it to the core is a
  change to the canonical spec, which this package does not make; the independent review of
  2026-11-30 permits the H1′ form (`Rounds ⊆ Nat ∧ 0 ∈ Rounds`) only in a sibling module.
- The TLC evidence is still small: one or two honest validators, two values, at most three
  rounds. It supports the proof; it does not replace it.
- The erased runs depend on Lemma E. The lemma is short and is proved. If it were wrong,
  those runs would not be checks of (2), while the earlier literal runs (5.3) would stand.
