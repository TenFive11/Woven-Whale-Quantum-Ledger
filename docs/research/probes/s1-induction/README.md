# S1 / O3: an inductive lock-evidence invariant for the canonical spec

Research work package S1 (open item O3), owner-authorised 2026-11-29. Spec:
`formal/formal_p2_corrected/WovenP2_Core.tla` (unchanged). New modules:

- `formal/formal_p2_corrected/WovenP2_Inductive.tla`: the candidates J0 to J3, the
  generators for TLC's inductiveness checks, `NoConflict` and `Msg_J0`.
- `formal/formal_p2_corrected/WovenP2_InductiveLocal.tla`: obligation (2) for one
  validator with the certificates as free variables (section 3).

The configs are `formal/formal_p2_corrected/ind_*.cfg`, beside the modules as
`run_core.sh` requires. Every log is in this directory under the config's name
(`<config>.log`; the JVM's proxy-option banner lines were removed). Every run
used `formal/tlc/run_core.sh` (tla2tools v1.7.4, which reports TLC2 2.19 of
08 Aug 2024) with `WORKERS=2` and a 60-minute cap (`timeout 3600`):

```sh
WORKERS=2 formal/tlc/run_core.sh WovenP2_InductiveLocal.tla ind_local_nodec_J2_r3_v2.cfg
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
initial state.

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

## 4. Max-adversary reduction for the global checks

The global configs (`ind_global_*`, `ind_msg_*`) fix the Byzantine sets to every
`(b, r, v)` (`MaxByz`), as `MC_MaxAdversary` does. Violation-preserving
reachability (Argued, the TLC README's argument applied here):

- For any reachable state `s` of the original spec, `s⁺` (the same state with
  the Byzantine sets full) is reachable in the max-adversary system: Byzantine
  steps map to stuttering, and every honest guard reads the Byzantine sets only
  through `HasPrevoteQC` / `HasPrecommitQC`, positively (no negated
  certificate anywhere in a guard), so an honest step enabled in `s` is enabled
  in `s⁺`, with the same effect.
- `NoConflict` and `Inv_QuorumBarrier` can only become false as messages are
  added, and `Inv_Agreement` does not read the Byzantine sets. So if they hold
  in `s⁺` they hold in `s`.
- For obligation (3) at the message level: `Msg_J0` reads the certificates only
  positively, so `Msg_J0(s) => Msg_J0(s⁺)`, and `NoConflict(s⁺) =>
  NoConflict(s)`.

`ind_global_2x1e_r2_J3_anybyz*.cfg` repeats one roster with the Byzantine sets
ranging over every subset (no reduction).

## 5. Results

### 5.1 Iterations of J (obligation (2), local, two rounds, two values)

| J | Config | TLC result | Distinct states | Time | CTI and how it was resolved |
|---|---|---|---|---|---|
| J0 (message-level: what the proof of (3) uses) | `ind_local_J0_r2_v2.cfg` | `Invariant J0 is violated` | 7,469,570 (initial states, then the CTI) | 7 min 35 s | Lock `(Nil, -1)` with an own precommit for `v1` in round 0 (J0 does not tie the lock to the precommits); the validator prevotes `v2` in round 1 as an unlocked validator, with no certificate for `v2`. Fixed by `Inv_LockProvenance` and `Inv_LockMaxPrecommit` (J1). |
| J1 = J0 + lock evidence | `ind_local_J1_r2_v2.cfg` | `Invariant J1 is violated` | 2,492,930 | 2 min 37 s | In round 0 at step PREVOTE, the validator already has a prevote for `v2` in round 1 (J1 allows a vote above the current round). It precommits `v1` in round 0, and the round-1 prevote then departs from it with no certificate for `v2`. Fixed by `Inv_RoundDiscipline` (J2). |
| J2 = J1 + round discipline | `ind_local_J2_r2_v2.cfg` | `No error has been found`, depth 1, queue 0 | 407,016 | 35 s | none |
| J3 = J2 + decision provenance | `ind_local_J3_r2_v2.cfg` | `No error has been found`, depth 1, queue 0 | 339,368 | 33 s | none |

The J0 to J3 runs used the first ordering of the generator. `ind_local_J1_r2_v2.cfg`
and `ind_local_J3_r2_v2.cfg` were re-run against the committed modules and gave
the same result and the same counts (2,492,930 and 339,368).

### 5.2 Obligation (2), local (every roster and Byzantine set, by section 3)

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

Not run to a result: the direct J3 check at two rounds and three values (stopped
by hand after 8.4 million initial states, because a free `qcPC` multiplies the
domain; the erased runs replace it). The r4 run used the first ordering of the
generator (proof history enumerated last); moving it earlier
(`ind_local_nodec_J2_r3_v2.cfg` re-run: the same 607,532 states, 96 s before,
85 s after) does not change the state set, and would not bring four rounds under
the cap: the count grows about a hundredfold per added round.

### 5.3 Global checks (literal, full roster, small)

The standard check on the full spec with every validator explicit, at the
smallest rosters: two honest validators. Max-adversary Byzantine sets (section
4) unless the name says `anybyz`. Crash and resume on, `DUMP_BYZ = FALSE`.

| Config | Roster, Byzantine | Fault bound | Rounds | Obligation | TLC result | Distinct states | Time |
|---|---|---|---|---|---|---|---|
| `ind_global_1x1_r2_J3.cfg` | 1 Warp + 1 Weft, none | both within | 2 | (2) | `No error has been found`, depth 1 | 150,633 | 1 min 35 s |
| `ind_global_2x1e_r2_J3.cfg` | 2 Warp + 1 Weft, {e1} | Warp within (f = 0), Weft over | 2 | (2) | `No error has been found`, depth 1 | 75,653 | 1 min 37 s |
| `ind_global_4x1ctl_r2_J3.cfg` | 4 Warp + 1 Weft, {w3, w4, e1} | both over | 2 | (2) | `No error has been found`, depth 1 | 1,029,933 | 20 min 7 s |
| `ind_global_2x1e_r1_J3_anybyz.cfg` | 2 + 1, {e1}, Byzantine sets over **every subset** (no reduction) | Warp within | 1 | (2) | `No error has been found`, depth 1 | 10,480 | 8 s |
| `ind_global_2x1e_r1_J3_maxbyz.cfg` | same, max adversary | Warp within | 1 | (2) | `No error has been found`, depth 1 | 863 | 3 s |
| `ind_global_2x1e_r3_J3.cfg` | 2 + 1, {e1} | Warp within | 3 (MaxRound 2) | (2) | **No result**: stopped by hand after about 11 minutes, still computing initial states (1,048,576 computed), log `ind_global_2x1e_r3_J3_stopped.log`. MaxRound 2 is covered by the local runs instead | — | — |

### 5.4 Obligation (1)

`INIT Init` (the core's) and `INIT InitMaxByz` (Byzantine sets full), `NEXT
NoStep`, `INVARIANT J3`, at the three regimes of the TLC README: 4 × 4 with
three rounds (MaxRound = 2), Byzantine `{w1}/{e1}`, `{w1, w2}/{e1}` and
`{w1, w2}/{e1, e2}`. All six (`ind_init_4x4_reg{1,2,3}_r3_{Init,InitMaxByz}.cfg`):
`No error has been found`, 1 distinct state, 3 s each. The local and global
inductiveness runs also check J on their initial states, which include `Init`
restricted to their constants. `ind_local_init_r3_v3.cfg` checks `Init` with
every pair of certificate sets: `No error has been found`, 45,760 distinct
states. (1) holds for every roster by inspection: in `Init` every message set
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
cross-round content of (3) at 4 × 4 rests on the written proof (section 6.2).

### 5.6 Negative controls

| Config | What is changed | Expected | TLC result |
|---|---|---|---|
| `ind_local_J3_r2_v2_unsafe.cfg` | `UNSAFE_UNLOCK = TRUE`, `UNLOCK_ENABLED = FALSE` (as `p2_1x1_unsafe.cfg`) | CTI | `Invariant J3 is violated`, 29 s: locked on `(v1, 0)`, the validator prevotes `v2` in round 1 with no certificate for `v2` |
| `ind_global_4x1ctl_r2_J3_safety.cfg` | both axes over the bound (4 + 1, {w3, w4, e1}) | (3) fails | `Invariant Inv_QuorumBarrier is violated by the initial state`: honest `w1` prevoted `v1` and `w2` prevoted `v2` in round 0, and the three Byzantine validators complete a prevote QC for each |
| `ind_msg_1x4ctl_r1.cfg`, `ind_msg_1x4ctl_r2.cfg` | 1 + 4, {w1, e3, e4}: both over | (3) fails | `Invariant Inv_QuorumBarrier is violated by the initial state` |
| `ind_msg_4x4reg3_r1.cfg` | Regime 3 | (3) fails | `Invariant Inv_QuorumBarrier is violated by the initial state` |

`ind_global_4x1ctl_r2_J3.cfg` (above) is the other half of the control: J
stays inductive with both axes over the bound. Inductiveness does not use the
fault bound; only obligation (3) does.

## 6. Written argument (Argued)

Unbounded rounds, any roster, any Byzantine set for (2); any roster with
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

| Obligation | Status | For which constants |
|---|---|---|
| (1) `Init ⇒ J` | **Model-checked (complete)** at 4 × 4, Regimes 1 to 3, three rounds, two values; in the local model with every certificate set (three rounds, three values). Immediate by inspection for any constants. | as stated |
| (2) J inductive | **Model-checked (complete)**, local model: Rounds = {0, 1} (MaxRound 1) with 2 values, all of J3 directly; Rounds = {0, 1, 2} (MaxRound 2) with 2 and 3 values, J2 in the decision-erased model. By the decomposition (section 3, **Argued**), these cover every roster and every Byzantine set at those rounds and values; the decision part is **Argued** (three lines). Globally, without the decomposition: **Model-checked (complete)** for the three two-validator rosters of 5.3 at MaxRound 1. MaxRound 3: **no result** (time cap). Unbounded rounds: **Argued** (6.1). | Rounds ≤ {0, 1, 2}, Values ≤ 3 |
| (3) `J ⇒ NoConflict` | **Model-checked (complete)** on the J-states for 1 + 1 and 2 + 1 at MaxRound 1; at the message level for 4 + 1 and 1 + 4 (one faulty validator on the f = 1 axis) at MaxRound ≤ 1, and for 4 × 4 Regimes 1 and 2 at one round only. Any roster and unbounded rounds: **Argued** (6.2). Controls with both axes over the bound fail as expected. | as stated |
| Max-adversary reduction for the global runs | **Argued** (section 4) | — |

So J is not "Proved", and no TLC result here is a result for unbounded rounds
or for 4 × 4 across rounds. What is new against §2.4 of the maths document: a
candidate whose inductiveness has no reachable-depth bound, checked completely
at MaxRound ≤ 2 for every roster (through the argued decomposition), and a
written proof of all three obligations for unbounded rounds that a TLAPS run
could check.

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
Without that lemma the TLC results stay bounded results: "Model-checked
(complete) for Rounds ≤ {0, 1, 2}". The written proof (6.1) needs no cutoff.
