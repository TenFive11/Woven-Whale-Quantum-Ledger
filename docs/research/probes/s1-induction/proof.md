# S1 / O3: a written proof that J is inductive and implies safety

Spec: `formal/formal_p2_corrected/WovenP2_Core.tla` (unchanged). The candidate `J` is `J3` of
`formal/formal_p2_corrected/WovenP2_Inductive.tla` (unchanged by this work). Written
2026-11-30. The README of this directory (sections 5 to 7) has the TLC results, and section
12 has the status after this proof.

The proof is written out by hand. It has not been machine-checked: no TLAPS run exists. Its
label is **Argued (written, not machine-checked), independently reviewed (one review,
2026-11-30)**; promotion to "reviewed proof within assumptions" awaits the owner. (It was first labelled Proved, in the
repository's sense "a complete argument is written here"; relabelled 2026-11-30 to the owner's
evidence ladder.) The review
(`.superpowers/sdd/2026-11-29-m2-1-acceptance-closure/s1-proof-review.md`) found the proof
valid, with 0 Critical, 1 Important and 9 Minor findings. The Important finding was about
cited TLC evidence, not the proof; its fixes and those of M1 to M3 and M5 are folded in. The
bounded TLC runs cited are supporting evidence for the lemmas and for the theorem at small
constants. They are not part of the proof.

Contents:

1. Setting, assumptions and the conjuncts of J.
2. Lemmas L1 to L5.
3. Theorem 2: `J ∧ [Next]_vars ⇒ J′`, case by case over the Core actions.
4. Lemma E: erasing decisions and Byzantine precommits (used to read the N1 TLC runs).
5. Theorem 1: `Init ⇒ J`.
6. Theorem 3: `J ∧ DisjunctiveFaultBound ⇒ NoConflict ∧ Inv_QuorumBarrier ∧ Inv_Agreement`.
7. Theorem 4: `Spec ⇒ □J`, and safety for every round.
8. What the proof covers and what it does not.
9. A round and value cutoff (Argued; not needed by the proof).

## 1. Setting

### 1.1 Assumptions

- **H0.** `CoreAssumptions` of the core (it is an `ASSUME` there). In particular `Warp` and
  `Weft` are finite, disjoint and nonempty; `Byzantine ⊆ Warp ∪ Weft`; `Nil`,
  `LockedUnknown` and `ABSENT` are distinct and none is in `Values`.
- **H1.** `Rounds` is a finite set of natural numbers. Theorem 1 also needs `0 ∈ Rounds`.
  The core does not assume H1; every config in the repository satisfies it. Consequences
  used below: `-1 ∉ Rounds`, `-2 ∉ Rounds`, every round is `≥ 0`, and every nonempty subset
  of `Rounds` has a least and a greatest element.
- **H2.** `UNSAFE_UNLOCK = FALSE`. With `UNSAFE_UNLOCK = TRUE` Theorem 2 is false (control
  `ind_local_J3_r2_v2_unsafe.cfg`, README 5.6).

Nothing else is assumed. `Warp`, `Weft`, `Byzantine`, `Values`, `UNLOCK_ENABLED`,
`CRASH_ENABLED` and `DUMP_BYZ` are arbitrary. Theorems 1 and 2, and the `□J` half of
Theorem 4, do not use the fault bound. Theorem 3 and the safety half of Theorem 4 do.

H1 asks for more than the proof uses (review M2). Finiteness of `Rounds` is used only in L3
and in Theorem 3(c). In L3, C8(c) already bounds every own precommit round by
`rMaxSigned[n]`, so the set of rounds there is finite anyway. Theorem 3(c) needs only a least
element, which every nonempty subset of `Nat` has. So the same proof should cover
`Rounds = Nat`, with `Rounds ⊆ Nat` and `0 ∈ Rounds` alone. That variant is not written out
here, and the theorems below are stated for finite `Rounds` only.

### 1.2 Notation

- `s` is a state satisfying `J`, `t` its successor, and a primed name is its value in `t`.
- `n` is the honest validator an honest action is about, and `r = curRound[n]` in `s`.
- `⟨a, ρ, x⟩` is the record `[s |-> a, r |-> ρ, v |-> x]`. Two records are equal iff their
  three fields are equal.
- "Own records of `m`" are the records with `s = m` in `prevotes` and `precommits`.
- `QC(ρ, x)` is `HasPrevoteQC(ρ, x)` and `PQC(ρ, x)` is `HasPrecommitQC(ρ, x)`; `QC′`, `PQC′`
  are the same in `t`.
- "The components of `m`" are `curRound[m]`, `step[m]`, `lockedVal[m]`, `lockedRound[m]`,
  `rMaxSigned[m]`, `pvProofHist[m]` and `decided[m]`.

### 1.3 The conjuncts

`J == J3 == TypeOK ∧ Inv_ProofHist ∧ Inv_SingleSlotUniqueness ∧ Inv_PrecommitJustified ∧
Inv_PrevoteRespectsPriorPrecommit ∧ Inv_LockProvenance ∧ Inv_LockMaxPrecommit ∧
Inv_RoundDiscipline ∧ Inv_DecideProvenance`. Labels used below:

| Label | Conjunct | Content |
|---|---|---|
| C1 | `TypeOK` | types of every variable except `pvProofHist`; lock consistency: `lockedVal = LockedUnknown ⟺ lockedRound = -2`, `lockedVal = Nil ⟺ lockedRound = -1`, `lockedVal ∈ Values ⟺ lockedRound ∈ Rounds` |
| C2 | `Inv_ProofHist` | (a) `pvProofHist ∈ [Honest → [Rounds → {-1} ∪ Rounds]]`; (b) `pvProofHist[m][ρ] ≠ -1 ⇒ OwnPrevote(m, ρ) ∈ Values ∧ pvProofHist[m][ρ] < ρ ∧ QC(pvProofHist[m][ρ], OwnPrevote(m, ρ))` |
| C3 | `Inv_SingleSlotUniqueness` | at most one own prevote and at most one own precommit per validator and round |
| C4 | `Inv_PrecommitJustified` | every value precommit `⟨m, ρ, x⟩` (`x ∈ Values`) has `QC(ρ, x)` |
| C5 | `Inv_PrevoteRespectsPriorPrecommit` | `⟨h, ρ0, x⟩ ∈ precommits ∧ ⟨h, ρ1, w⟩ ∈ prevotes ∧ ρ1 > ρ0 ∧ w ≠ x` (with `x, w ∈ Values`) `⇒ ∃ ρ ∈ Rounds : ρ0 ≤ ρ < ρ1 ∧ QC(ρ, w)` |
| C6 | `Inv_LockProvenance` | (a) `lockedVal[m] ∈ Values ⇒ ⟨m, lockedRound[m], lockedVal[m]⟩ ∈ precommits ∧ QC(lockedRound[m], lockedVal[m])`; (b) is C4 |
| C7 | `Inv_LockMaxPrecommit` | `lockedVal[m] ≠ LockedUnknown ⇒` every own value precommit of `m` has round `≤ lockedRound[m]` |
| C8 | `Inv_RoundDiscipline` | (a) `rMaxSigned[m] ≤ curRound[m]`; (b) own prevotes of `m` have round `≤ rMaxSigned[m]`; (c) own precommits likewise; (d) `step[m] = "PROPOSE" ∧ lockedVal[m] ≠ LockedUnknown ⇒` every own record of `m` has round `< curRound[m]` |
| C9 | `Inv_DecideProvenance` | `decided[m] ≠ Nil ⇒ ∃ ρ ∈ Rounds : PQC(ρ, decided[m])` |

C6(b) and C4 are the same formula, so a proof of C4′ is a proof of C6(b)′.

## 2. Lemmas

### L1 (monotonicity of certificates)

*If `prevotes ⊆ prevotes~` and `byzPrevotes ⊆ byzPrevotes~`, then `QC(ρ, x) ⇒ QC~(ρ, x)`
for all `ρ, x`. The same holds for precommits and `PQC`.*

Proof. `PrevoteSigners(ρ, x)` is the union of `{ m.s : m ∈ prevotes, m.r = ρ, m.v = x }`
and the same set over `byzPrevotes`. Both set-builder terms are monotone in the underlying
set, so `PrevoteSigners(ρ, x) ⊆ PrevoteSigners~(ρ, x)`. Intersecting with `Warp` keeps the
inclusion, and both sides are subsets of the finite set `Warp` (H0), so
`Cardinality` is monotone (`FS_Subset`). The same holds for `Weft`. So `Quorum` passes from
the smaller to the larger signer set, and `x ∈ Values` is unchanged. The precommit case is
the same text. ∎

TLC: `L1_QuorumMonotone` (every pair `S ⊆ T` of validator sets) holds at 4 × 4 with
Regimes 1 and 2 and at 7 + 4 (`ind_lemma_const_*.cfg`).

### L2 (own record under single slot)

*Assume C1. For `m ∈ Honest` and `ρ ∈ Rounds`: (i) `OwnPrevote(m, ρ) = ABSENT` iff no record
in `prevotes` has `s = m` and `r = ρ`. (ii) If moreover C3 holds, then for every
`x ∈ Values ∪ {Nil}`: `⟨m, ρ, x⟩ ∈ prevotes ⟺ OwnPrevote(m, ρ) = x`. The same holds for
`precommits` and `OwnPrecommit`.*

Proof. Let `M = { p ∈ prevotes : p.s = m ∧ p.r = ρ }`. By C1 every `p ∈ M` is the record
`⟨m, ρ, p.v⟩` with `p.v ∈ Values ∪ {Nil}`.
(i) If `M = {}`, the `IF` returns `ABSENT`. If `M ≠ {}`, the `CHOOSE` returns some `p ∈ M`
and `OwnPrevote(m, ρ) = p.v ∈ Values ∪ {Nil}`, which is not `ABSENT` (H0).
(ii) By C3 two elements of `M` have equal `v`, so they are equal records, and `|M| ≤ 1`. If
`M = {p}`, `OwnPrevote(m, ρ) = p.v`, and `⟨m, ρ, x⟩ ∈ prevotes ⟺ ⟨m, ρ, x⟩ = p ⟺ x = p.v`.
If `M = {}`, both sides are false (`x ≠ ABSENT`). ∎

Consequence: under C1 and C3, `OwnPrevote(m, ρ)` depends only on the own records of `m`.

TLC: `L2_OwnSlot` holds on every single-slot prevote and precommit set of one validator with
`Rounds = {0, 1, 2, 3}` and 2 values (`ind_lemma_slots_1x1e_r4.cfg`, 65,536 states).

### L3 (the maximum in `ResumeIncompleteHeight`)

*Assume C1 and C3. Let `P = { p ∈ precommits : p.s = n ∧ p.v ∈ Values }`. If `P ≠ {}`, then in
`ResumeIncompleteHeight(n, ·)` `maxR` is the greatest element of `{ p.r : p ∈ P }`, and
`recVal` is the unique `x` with `⟨n, maxR, x⟩ ∈ P`. If `P = {}`, `maxR = -1` and
`recVal = Nil`.*

Proof. `X = { p.r : p ∈ P } ⊆ Rounds` is nonempty and finite (H1), so it has a greatest
element `g`. `g` satisfies the `CHOOSE` predicate (`g ∈ X` and `∀ p ∈ P : p.r ≤ g`), and any
element satisfying it is `≥` every element of `X`, so equals `g`; the `CHOOSE` returns `g`.
`{ p ∈ P : p.r = g }` is nonempty because `g ∈ X`, and by C3 (and C1, as in L2) it is a
single record `⟨n, g, x⟩`; the second `CHOOSE` returns it. The case `P = {}` is the `ELSE`
branches. ∎

TLC: `L3_ResumeMax`, an action property on the real action, holds from every single-slot
precommit set with `Rounds = {0, 1, 2, 3}` (`ind_lemma_resume_1x1e_r4.cfg`, 327,680 states).

### L4 (frame)

*Every step of `Next` is one of:*

- *an action of one honest `n` that changes only the components of `n`, keeps
  `prevotes ⊆ prevotes′` and `precommits ⊆ precommits′`, adds at most one record in total,
  signed by `n`, and leaves the Byzantine sets unchanged; or*
- *a Byzantine action that changes only `byzPrevotes` and `byzPrecommits`, each to a
  superset.*

Proof, by the `EXCEPT ![n]` and `UNCHANGED` clauses of each action:

| Action | Changes |
|---|---|
| `HonestPrevoteValue(n, v, vr)` | `prevotes ∪ {⟨n, r, v⟩}`; `pvProofHist[n][r]`, `rMaxSigned[n]`, `step[n]` |
| `HonestPrevoteNil(n)` | `prevotes ∪ {⟨n, r, Nil⟩}`; `rMaxSigned[n]`, `step[n]` |
| `HonestPrecommitAndLock(n, v)` | `precommits ∪ {⟨n, r, v⟩}`; `lockedVal[n]`, `lockedRound[n]`, `rMaxSigned[n]`, `step[n]` |
| `HonestPrecommitNil(n)` | `precommits ∪ {⟨n, r, Nil⟩}`; `rMaxSigned[n]`, `step[n]` |
| `HonestAdvanceRound(n, rNext)` | `curRound[n]`, `step[n]` |
| `HonestDecide(n, ρ, v)` | `decided[n]` |
| `CrashToQuarantine(n)` | `lockedVal[n]`, `lockedRound[n]` |
| `ResumeIncompleteHeight(n, rResume)` | `lockedVal[n]`, `lockedRound[n]`, `curRound[n]`, `step[n]` |
| `ByzantinePrevote(b, ρ, x)` | `byzPrevotes ∪ {⟨b, ρ, x⟩}` |
| `ByzantinePrecommit(b, ρ, x)` | `byzPrecommits ∪ {⟨b, ρ, x⟩}` |
| `ByzantineDump` | `byzPrevotes` and `byzPrecommits` set to `FullByz`, which by C1 contains the old sets: C1 says each is a subset of `[s: Byzantine, r: Rounds, v: Values]`, and that is the set `FullByz(·)` denotes |

Every other variable is in the action's `UNCHANGED` list. ∎

TLC: `L4_Frame`, an action property, holds on the 2 + 1 `{e1}` every-subset model at
`Rounds = {0}` and on the 1 + 1 `{e1}` every-subset model at `Rounds = {0, 1}` with
`DUMP_BYZ = TRUE` (`ind_lemma_frame_*.cfg`).

### L5 (locality and positivity)

For honest `m`, let `J_m` be the conjunction of C2(b), C3, C4, C5, C6(a), C7, C8 and C9 with
the validator variable fixed to `m`: in C2(b), C3, C6(a), C7, C8 and C9 the bound validator
is `m`; in C4 the precommit records with `s = m`; in C5 `h = m`. Let C2(a) be split as
"`pvProofHist` is a function on `Honest`" and "`pvProofHist[m] ∈ [Rounds → {-1} ∪ Rounds]`",
and put the second part in `J_m`.

*(a) Under C1, `J ⟺ C1 ∧ (pvProofHist is a function on Honest) ∧ ∀ m ∈ Honest : J_m`.*

*(b) Let `u` and `u~` be states that give the same components to `m` and the same own records
of `m`, with C1 in both, and such that every certificate of `u` is one of `u~`
(`QC_u ⇒ QC_u~` and `PQC_u ⇒ PQC_u~`). Then `J_m(u) ⇒ J_m(u~)`.*

Proof. (a) Each of C2 to C9 is a universal statement over honest validators, or, for C4,
over records of `precommits`, whose signer is honest by C1. So it splits into one conjunct
per honest validator.

(b) What each conjunct of `J_m` reads:

| Conjunct | Reads |
|---|---|
| C2(b) | `pvProofHist[m]`, `OwnPrevote(m, ·)`, `QC` in the consequent |
| C3 | own records of `m` |
| C4 | own precommits of `m`, `QC` in the consequent |
| C5 | own records of `m`, `QC` inside `∃` in the consequent |
| C6(a) | `lockedVal[m]`, `lockedRound[m]`, an own precommit of `m`, `QC` in the consequent |
| C7 | `lockedVal[m]`, `lockedRound[m]`, own precommits of `m` |
| C8 | `curRound[m]`, `step[m]`, `lockedVal[m]`, `rMaxSigned[m]`, own records of `m` |
| C9 | `decided[m]`, `PQC` inside `∃` in the consequent |

`OwnPrevote(m, ·)` depends only on the own records of `m`: by its definition the `IF` and
the `CHOOSE` read the predicate `p ∈ prevotes ∧ p.s = m ∧ p.r = ρ`, which has the same
extension in `u` and `u~`, and `CHOOSE` depends only on the extension of its predicate. So
every ingredient except the certificates is equal in `u` and `u~`. Every certificate
occurrence is positive: it is in the consequent of an implication, possibly under `∃` and
`∧`, and never under a negation or in an antecedent. A formula that is positive in an atom
stays true when that atom goes from false to true. ∎

Use. For an honest action of `n` and any honest `m ≠ n`, L4 gives `t` the same components
of `m` and the same own records of `m` as `s`, and messages only grow, so by L1 every
certificate of `s` is one of `t`. Hence `J_m(t)` by L5(b). For a Byzantine action the same
holds for every honest `m`. So in each case below only C1′, the domain of `pvProofHist′`
(preserved by `EXCEPT`) and `J_n(t)` need a proof.

TLC: the local model (README section 3) adds certificates with `QCGrow` from every J-state,
which is the positivity half of L5 at its constants.

## 3. Theorem 2: J is inductive

**Theorem 2.** *Under H0, H1 and H2, `J ∧ [Next]_vars ⇒ J′`.*

Proof. Let `s` satisfy `J` and `s → t` be a step of `[Next]_vars`. If it is a stuttering
step, `t = s` on `vars`, so `J(t)`. Otherwise it is one of the eleven disjuncts of `Next`,
treated in A1 to A11. By section 2, "Use", it is enough in A1 to A8 to prove C1′ and
`J_n(t)`, and in A9 to A11 to prove C1′. In every case `J_n(t)` is proved conjunct by
conjunct: C1′, then C3′ (so that L2 applies in `t`), then the rest.

Three facts about `s` recur, so they are named here.

- **F1.** For honest `m`, `C8(a)` gives `rMaxSigned[m] ≤ curRound[m]`, so
  `IF ρ > rMaxSigned[m] THEN ρ ELSE rMaxSigned[m]` with `ρ = curRound[m]` equals `ρ`.
  So every signing action sets `rMaxSigned′[n] = r`.
- **F2.** By C8(b, c) and F1's first part, every own record of `n` in `s` has round
  `≤ rMaxSigned[n] ≤ r`.
- **F3.** `curRound[n] ∈ Rounds` (C1), so `r ∈ Rounds = DOMAIN pvProofHist[n]` (C2(a)).

### A1. `HonestPrevoteValue(n, v, vr)`

Guard: `n ∈ Honest`; `v ∈ Values`; `u = lockedVal[n] ≠ LockedUnknown`;
`step[n] = "PROPOSE"`; `OwnPrevote(n, r) = ABSENT`; and one of

- D1: `u = Nil ∧ rl = -1 ∧ vr = -1`;
- D2: `u = v ∧ rl ≥ 0 ∧ vr = -1`;
- D3: `PriorRoundUnlockProofValid(n, r, v, vr)`, that is `UNLOCK_ENABLED`, `u ∈ Values`,
  `v ≠ u`, `rl ≥ 0`, `vr ∈ Rounds`, `rl ≤ vr < r` and `QC(vr, v)`;
- D4: `UNSAFE_UNLOCK ∧ …`, false by H2.

Here `rl = lockedRound[n]`, and `vr ∈ {-1} ∪ Rounds` by the quantifier in `Next`. Effect:
`prevotes′ = prevotes ∪ {p}` with `p = ⟨n, r, v⟩`; `pvProofHist′[n][r] = vr`;
`rMaxSigned′[n] = r` (F1); `step′[n] = "PREVOTE"`; everything else unchanged.

- **C1′.** `p` has `s = n ∈ Honest`, `r ∈ Rounds` (F3), `v ∈ Values`, so `prevotes′` is well
  typed. `rMaxSigned′[n] = r ∈ Rounds`. `step′[n] ∈ StepSet`. Locks, `curRound` and the other
  sets are unchanged.
- **C3′.** By the guard and L2(i), `s` has no prevote with `s = n` and `r = r`. So `p` is the
  only one in `t`. Every other slot and `precommits` are unchanged.
- **C2′.** (a) `vr ∈ {-1} ∪ Rounds` and `r ∈ DOMAIN pvProofHist[n]` (F3), so `EXCEPT` keeps
  the type. (b) At round `r`: if `vr = -1` there is nothing to show. Otherwise D1 and D2 are
  excluded (they have `vr = -1`), so D3 holds: `vr < r` and `QC(vr, v)`, hence `QC′(vr, v)`
  by L1; and `OwnPrevote′(n, r) = v ∈ Values` by L2(ii) in `t` (C1′, C3′, `p ∈ prevotes′`).
  At a round `ρ ≠ r`: `pvProofHist′[n][ρ] = pvProofHist[n][ρ]`, the own prevotes of `n` at
  `ρ` are unchanged, so `OwnPrevote′(n, ρ) = OwnPrevote(n, ρ)` (L2), and C2(b) in `s` with L1
  gives C2(b) in `t`.
- **C4′, C6(a)′, C7′, C9′.** Locks, `precommits` and `decided` are unchanged, and the
  certificates grow (L1).
- **C5′.** Let `⟨n, ρ0, x⟩ ∈ precommits′ = precommits` and `⟨n, ρ1, w⟩ ∈ prevotes′` with
  `x, w ∈ Values`, `ρ1 > ρ0`, `w ≠ x`. If the prevote is in `s`, C5 in `s` gives a witness,
  and L1 keeps its certificate. Otherwise it is `p`: `ρ1 = r` and `w = v`, and the task is a
  `ρ ∈ Rounds` with `ρ0 ≤ ρ < r` and `QC′(ρ, v)`. Since `u ≠ LockedUnknown`, C7 gives
  `ρ0 ≤ rl`.
  - D1: `rl = -1`, so `ρ0 ≤ -1`, against `ρ0 ∈ Rounds ⊆ Nat` (H1). No such pair exists.
  - D2: `u = v ∈ Values`, so `rl ∈ Rounds` (C1), and C6(a) gives `⟨n, rl, v⟩ ∈ precommits`
    and `QC(rl, v)`. `step[n] = "PROPOSE"` and `u ≠ LockedUnknown`, so C8(d) gives `rl < r`.
    Take `ρ = rl`: `ρ0 ≤ rl < r` and `QC′(rl, v)` by L1.
  - D3: `rl ≤ vr < r`, `vr ∈ Rounds` and `QC(vr, v)`. Take `ρ = vr`: `ρ0 ≤ rl ≤ vr < r`, and
    `QC′(vr, v)` by L1.
- **C8′.** (a) `rMaxSigned′[n] = r = curRound′[n]`. (b) Old own prevotes have round `≤ r`
  (F2); `p` has round `r`. (c) Own precommits are unchanged, round `≤ r` (F2). (d)
  `step′[n] = "PREVOTE"`, so (d) is vacuous for `n`.

### A2. `HonestPrevoteNil(n)`

Guard: `lockedVal[n] ≠ LockedUnknown`, `step[n] = "PROPOSE"`, `OwnPrevote(n, r) = ABSENT`.
Effect: `prevotes′ = prevotes ∪ {p}` with `p = ⟨n, r, Nil⟩`; `rMaxSigned′[n] = r` (F1);
`step′[n] = "PREVOTE"`; `pvProofHist` and everything else unchanged.

- **C1′, C3′.** As in A1 (`Nil ∈ Values ∪ {Nil}`).
- **C2′.** (a) unchanged. (b) At round `r`: in `s`, `pvProofHist[n][r] ≠ -1` would give
  `OwnPrevote(n, r) ∈ Values` by C2(b), against the guard (`ABSENT ∉ Values`). So
  `pvProofHist′[n][r] = -1`. At `ρ ≠ r`, as in A1.
- **C4′, C6(a)′, C7′, C9′.** As in A1.
- **C5′.** The antecedent needs a prevote `⟨n, ρ1, w⟩` with `w ∈ Values`. `p` has value
  `Nil ∉ Values`, so every instance uses records of `s`, and C5 with L1 applies.
- **C8′.** As in A1.

### A3. `HonestPrecommitAndLock(n, v)`

Guard: `v ∈ Values`; `lockedVal[n] ≠ LockedUnknown`; `step[n] = "PREVOTE"`;
`OwnPrecommit(n, r) = ABSENT`; `QC(r, v)`; `r > lockedRound[n]`; and a lock-rule disjunct.
The proof below does not use the lock-rule disjunct. Effect:
`precommits′ = precommits ∪ {c}` with `c = ⟨n, r, v⟩`; `lockedVal′[n] = v`;
`lockedRound′[n] = r`; `rMaxSigned′[n] = r` (F1); `step′[n] = "PRECOMMIT"`; `prevotes`,
`pvProofHist`, `curRound`, `decided` and the Byzantine sets unchanged.

- **C1′.** `c` is well typed (F3). `lockedVal′[n] = v ∈ Values` and
  `lockedRound′[n] = r ∈ Rounds`: the third equivalence holds, and the first two hold with
  both sides false (`v ≠ LockedUnknown`, `v ≠ Nil`; `r ≠ -2`, `r ≠ -1` by H1).
- **C3′.** By the guard and L2(i), `c` is the only precommit of `n` at `r` in `t`.
- **C2′.** `pvProofHist`, `prevotes` and the Byzantine prevotes are unchanged, so every
  ingredient of C2 is unchanged.
- **C4′ (and C6(b)′).** Old records: C4 and L1. The new record `c`: `QC(r, v)` is in the
  guard, and `prevotes` is unchanged, so `QC′(r, v)`.
- **C5′.** A new instance must use `c` as its precommit, so `ρ0 = r`, and needs an own prevote
  `⟨n, ρ1, w⟩ ∈ prevotes′ = prevotes` with `ρ1 > r`. By F2 every own prevote of `n` has round
  `≤ r`. So there is no new instance; old instances keep their witnesses (L1).
- **C6(a)′.** `lockedVal′[n] = v ∈ Values`, and `⟨n, lockedRound′[n], v⟩ = c ∈ precommits′`;
  `QC′(r, v)` as in C4′.
- **C7′.** `lockedVal′[n] = v ≠ LockedUnknown`. Old own value precommits have round `≤ r`
  (F2), and `c` has round `r = lockedRound′[n]`.
- **C8′.** (a) `rMaxSigned′[n] = r = curRound′[n]`. (b) unchanged, `≤ r` (F2). (c) old `≤ r`
  (F2), `c` at `r`. (d) `step′[n] = "PRECOMMIT"`: vacuous.
- **C9′.** `decided` unchanged; `PQC` grows (L1).

### A4. `HonestPrecommitNil(n)`

Guard: `lockedVal[n] ≠ LockedUnknown`, `step[n] = "PREVOTE"`, `OwnPrecommit(n, r) = ABSENT`.
Effect: `precommits′ = precommits ∪ {c}` with `c = ⟨n, r, Nil⟩`; `rMaxSigned′[n] = r` (F1);
`step′[n] = "PRECOMMIT"`; everything else unchanged.

- **C1′, C3′.** As in A3 for `c`; locks unchanged.
- **C2′.** As in A3.
- **C4′.** `c` has value `Nil ∉ Values`; old records by C4 and L1.
- **C5′.** The antecedent needs a precommit with value in `Values`; `c` is not one.
- **C6(a)′.** Locks unchanged; the lock's precommit is still in `precommits′`; L1.
- **C7′.** `c` is not a value precommit; old ones are unchanged.
- **C8′.** As in A3.
- **C9′.** As in A3.

### A5. `HonestAdvanceRound(n, rNext)`

Guard: `lockedVal[n] ≠ LockedUnknown`, `rNext ∈ Rounds`, `rNext > r`. Effect:
`curRound′[n] = rNext`, `step′[n] = "PROPOSE"`; everything else unchanged.

- **C1′.** `rNext ∈ Rounds`; `"PROPOSE" ∈ StepSet`.
- **C2′ to C7′, C9′.** None reads `curRound` or `step` (section 2, L5 table), and nothing
  they read changed.
- **C8′.** (a) `rMaxSigned[n] ≤ r < rNext`. (b, c) unchanged. (d) `step′[n] = "PROPOSE"` and
  `lockedVal′[n] ≠ LockedUnknown`, so it must hold: every own record has round
  `≤ rMaxSigned[n] ≤ r < rNext` (F2).

### A6. `HonestDecide(n, ρ, v)`

Guard: `v ∈ Values`, `ρ ∈ Rounds`, `PQC(ρ, v)`, `decided[n] = Nil`. Effect:
`decided′[n] = v`; everything else unchanged.

- **C1′.** `v ∈ Values`.
- **C9′.** `decided′[n] = v ≠ Nil`, and `ρ` is a witness: `PQC′(ρ, v) = PQC(ρ, v)`, since the
  message sets are unchanged.
- **C2′ to C8′.** None reads `decided`, and nothing else changed.

### A7. `CrashToQuarantine(n)`

Guard: `CRASH_ENABLED`, `lockedVal[n] ≠ LockedUnknown`. Effect:
`lockedVal′[n] = LockedUnknown`, `lockedRound′[n] = -2`; everything else unchanged.

- **C1′.** The first equivalence holds with both sides true. The other two hold with both
  sides false: `LockedUnknown ≠ Nil` and `LockedUnknown ∉ Values` (H0); `-2 ≠ -1` and
  `-2 ∉ Rounds` (H1).
- **C6(a)′.** `lockedVal′[n] ∉ Values`: vacuous.
- **C7′.** `lockedVal′[n] = LockedUnknown`: vacuous.
- **C8′.** (a) to (c) unchanged. (d) is vacuous since `lockedVal′[n] = LockedUnknown`.
- **C2′ to C5′, C9′.** None reads the lock.

### A8. `ResumeIncompleteHeight(n, rResume)`

Guard: `CRASH_ENABLED`, `lockedVal[n] = LockedUnknown`, `rResume ∈ Rounds`,
`rResume > rMaxSigned[n]`. Effect: `lockedVal′[n] = recVal`, `lockedRound′[n] = maxR`,
`curRound′[n] = rResume`, `step′[n] = "PROPOSE"`; everything else unchanged. Let `P` be the
set of own value precommits of `n`. By L3: if `P ≠ {}`, `maxR` is the greatest round in `P`
and `⟨n, maxR, recVal⟩ ∈ P`, so `recVal ∈ Values` and `maxR ∈ Rounds`; if `P = {}`,
`(recVal, maxR) = (Nil, -1)`.

- **C1′.** In both cases the lock is consistent: `(x, g) ∈ Values × Rounds`, or `(Nil, -1)`.
  `rResume ∈ Rounds`, `"PROPOSE" ∈ StepSet`.
- **C6(a)′.** If `P ≠ {}`: `⟨n, maxR, recVal⟩ ∈ precommits′ = precommits`, and C4 in `s` gives
  `QC(maxR, recVal)`; the messages are unchanged. If `P = {}`: `lockedVal′[n] = Nil ∉ Values`,
  vacuous.
- **C7′.** `lockedVal′[n] ≠ LockedUnknown`, so it must hold. If `P ≠ {}`, every element of `P`
  has round `≤ maxR` (L3). If `P = {}`, there is nothing to check.
- **C8′.** (a) `rMaxSigned[n] < rResume = curRound′[n]`. (b, c) unchanged. (d)
  `step′[n] = "PROPOSE"` and `lockedVal′[n] ≠ LockedUnknown`, so it must hold: every own record
  has round `≤ rMaxSigned[n] < rResume` (C8(b, c) in `s`).
- **C2′ to C5′, C9′.** None reads the lock, `curRound` or `step`, and nothing else changed.

Note that `rResume` may be below the old `curRound[n]`; the proof does not need it to be
above.

### A9 to A11. `ByzantinePrevote`, `ByzantinePrecommit`, `ByzantineDump`

The new records `⟨b, ρ, x⟩` have `b ∈ Byzantine`, `ρ ∈ Rounds`, `x ∈ Values` (the guard, or
the definition of `FullByz`), so C1′ holds. Nothing else in C1 changes. By L4 and L1 the
certificates grow and nothing honest changes, so `J_m(t)` for every honest `m` by L5(b). ∎

### 3.1 Summary of the case split

| Action | C1 | C2 | C3 | C4 | C5 | C6(a) | C7 | C8 | C9 |
|---|---|---|---|---|---|---|---|---|---|
| A1 prevote value | types | D3 or −1 | ABSENT | frame | **D1, D2, D3** | frame | frame | F1, F2 | frame |
| A2 prevote Nil | types | −1 by C2 | ABSENT | frame | Nil | frame | frame | F1, F2 | frame |
| A3 precommit and lock | lock types | frame | ABSENT | guard | F2 | `c` | F2 | F1, F2 | L1 |
| A4 precommit Nil | types | frame | ABSENT | Nil | Nil | L1 | Nil | F1, F2 | L1 |
| A5 advance | types | frame | frame | frame | frame | frame | frame | F2 | frame |
| A6 decide | types | frame | frame | frame | frame | frame | frame | frame | guard |
| A7 crash | lock types | frame | frame | frame | frame | vacuous | vacuous | vacuous (d) | frame |
| A8 resume | lock types | frame | frame | frame | frame | L3, C4 | L3 | guard, C8 | frame |
| A9 to A11 Byzantine | types | L5 | L5 | L5 | L5 | L5 | L5 | L5 | L5 |

Every cell is written out above. **Status: Argued (written), independently reviewed** for every case (not
machine-checked; promotion to "reviewed proof within assumptions" awaits the owner). The cell where the lock rule matters is A1 × C5: D1 is excluded by C7,
and D2 and D3 each provide a witness round in `[ρ0, r)`. A3 needs neither its lock-rule
disjunct nor `r > lockedRound[n]` for J. It uses the guards `QC(r, v)` and
`OwnPrecommit(n, r) = ABSENT`, F1 and F2, and H0 and H1 for the sentinels in C1′.

## 4. Lemma E: erasing decisions and Byzantine precommits

This lemma is not used by Theorem 2. It says what the `ind_erased_*` TLC runs check (README
section 12), and it replaces the "Decision part (Argued)" of README section 3 by a proof
for the global model.

Let `E(u)` be `u` with `decided` set to `[m ∈ Honest ↦ Nil]` and `byzPrecommits` set to
`{}`. Let `T_E(u)` be "`decided ∈ [Honest → Values ∪ {Nil}]` and
`byzPrecommits ⊆ [s: Byzantine, r: Rounds, v: Values]`" in `u`. `NextErased` is `Next`
without `HonestDecide`, `ByzantinePrecommit` and `ByzantineDump`
(`WovenP2_InductiveErased.tla`).

**Lemma E.** *Let `DUMP_BYZ = FALSE`. Suppose every state `u` with `J2(u)` and `E(u) = u`, and
every step `u → u′` of `NextErased`, satisfy `J2(u′)`. Then `J2 ∧ [Next]_vars ⇒ J2′`.* The converse
also holds, and it is immediate: with `DUMP_BYZ = FALSE` every `NextErased` step is a `Next`
step (review M5).

Proof.

- **E1.** `J2` reads `decided` and `byzPrecommits` only in C1, and only through `T_E`. (C9
  is not in `J2`; `PQC` occurs only in C9.) So `J2(u) ⟺ J2(E(u)) ∧ T_E(u)`.
- **E2.** No disjunct of `NextErased` reads `decided` or `byzPrecommits` in its guard or in
  its assignments. Each lists both in its `UNCHANGED` clause. (The only guard reading a
  certificate is `HasPrevoteQC`, which reads `prevotes` and `byzPrevotes`.) So if `u → u′`
  is a step of such an action, so is `E(u) → E(u′)`.
- Now let `J2(s)` and `s → t`. If the step is a stutter, `J2(t)` is immediate.
  - If it is `HonestDecide` or `ByzantinePrecommit`, it changes only `decided` or only
    `byzPrecommits`, to well-typed values. So `E(t) = E(s)` and `T_E(t)`, and
    `J2(t) ⟺ J2(E(s)) ∧ T_E(t)`, which holds by E1.
  - `ByzantineDump` is disabled.
  - Otherwise the step is one of `NextErased`. `E(s)` is a `J2` state (E1) with
    `E(E(s)) = E(s)`, and `E(s) → E(t)` is a `NextErased` step (E2). So `J2(E(t))` by
    hypothesis. `T_E(t)` holds because the step leaves both variables unchanged and `T_E(s)`
    holds. So `J2(t)` by E1. ∎

C9 is then preserved by A6 and by L1 (sections 3 and 2), so `J3 = J2 ∧ C9` is inductive
whenever `J2` is. The TLC run checks the hypothesis of Lemma E at its constants. Its initial
predicate `IndInitErased_J2` is exactly the set of states `u` with `J2(u)` and `E(u) = u`. Each
conjunct of `GenHonest(2, "nil")` is implied by `TypeOK ∧ J2 ∧ E(u) = u`, as the comments of
`WovenP2_Inductive.tla` say, and `J2` is a final conjunct. This exactness of the generator
is checked by inspection, conjunct by conjunct, so it is **Argued**, as it is for every
earlier inductiveness run (review M6). The invariant `Erased` confirms that `NextErased`
keeps `E(u) = u`.

## 5. Theorem 1: `Init ⇒ J`

*Under H0 and H1 (with `0 ∈ Rounds`), `Init ⇒ J`.*

Proof. In `Init`, every honest `m` has `curRound = 0 ∈ Rounds`, `step = "PROPOSE"`, lock
`(Nil, -1)`, `rMaxSigned = -1`, `decided = Nil` and `pvProofHist[m] = [ρ ↦ -1]`, and every
message set is empty.

- C1: the types hold, and the lock equivalences hold (`Nil` with `-1`; both other sides
  false).
- C2: (a) the type holds; (b) every entry is `-1`.
- C3, C4, C5 and C7: they quantify over records, and there are none.
- C6(a): `Nil ∉ Values`, so vacuous.
- C8: (a) `-1 ≤ 0`; (b) to (d) quantify over own records, and there are none.
- C9: `decided = Nil`. ∎

## 6. Theorem 3: `J ⇒` safety under the disjunctive fault bound

Fix an axis `A ∈ {Warp, Weft}` with `|Byzantine ∩ A| ≤ f_A`, which `DisjunctiveFaultBound`
provides. Write `k = |A|`, `f = f_A = (k − 1) div 3` and `q = Q_A = k − f`. Since `A ≠ {}`,
`k ≥ 1` and `3f ≤ k − 1`.

**L6 (arithmetic).** *`2q − k − f ≥ 1` and `q − f ≥ 1`.* Proof: `2q − k − f = k − 3f ≥ 1`
and `q − f = k − 2f ≥ k − 3f ≥ 1`. ∎ TLC: `L6_Arith`, `k = 1 … 60`.

**L7 (honest overlap).** *If `S1` and `S2` are quorums, then `(S1 ∩ S2 ∩ A) \ Byzantine ≠ {}`.*
Proof: `|S1 ∩ A| ≥ q` and `|S2 ∩ A| ≥ q`, and `|(S1 ∪ S2) ∩ A| ≤ k`. By inclusion and
exclusion, `|S1 ∩ S2 ∩ A| ≥ 2q − k`. Removing the at most `f` Byzantine members leaves at
least `2q − k − f ≥ 1` (L6). ∎ TLC: `L7_Overlap` (4 × 4 Regimes 1 and 2, 7 + 4); without the
bound hypothesis it fails at Regime 3 (`ind_lemma_const_4x4reg3_unbounded.cfg`).

**L8 (honest member).** *A quorum `S` has `(S ∩ A) \ Byzantine ≠ {}`.* Proof:
`|S ∩ A| − f ≥ q − f ≥ 1` (L6). ∎

**L9 (honest signers are honest records).** *Assume C1. If `h ∈ PrevoteSigners(ρ, x)` and
`h ∉ Byzantine`, then `⟨h, ρ, x⟩ ∈ prevotes`. The same holds for precommits.* Proof: by C1 every
signer drawn from `byzPrevotes` is in `Byzantine`. So `h = p.s` for some `p ∈ prevotes` with
`p.r = ρ` and `p.v = x`, and by C1 `p = ⟨h, ρ, x⟩`. ∎

**Theorem 3.** *Under H0, H1 and `DisjunctiveFaultBound`, `J ⇒ Inv_QuorumBarrier ∧ NoConflict
∧ Inv_Agreement`.*

Proof. Assume `J`.

(b) A precommit certificate `PQC(ρ0, v)` gives an honest `h ∈ A` with `⟨h, ρ0, v⟩ ∈
precommits` (L8, L9), so `QC(ρ0, v)` by C4.

(c) Barrier. Let `PQC(ρ0, v)`, `w ≠ v` (hence a certificate for `w` needs `w ∈ Values`),
and suppose `R = { ρ ∈ Rounds : ρ ≥ ρ0 ∧ QC(ρ, w) }` is nonempty. It is a finite set of
naturals (H1), so it has a least element `ρ1`.

- If `ρ1 = ρ0`: by (b), `QC(ρ0, v)`. The prevote signer sets of `(ρ0, v)` and `(ρ0, w)` are
  quorums, so by L7 they share an honest `h`, and by L9 `⟨h, ρ0, v⟩` and `⟨h, ρ0, w⟩` are both
  in `prevotes`. C3 gives `v = w`: a contradiction.
- If `ρ1 > ρ0`: the precommit signers of `(ρ0, v)` and the prevote signers of `(ρ1, w)` are
  quorums and share an honest `h` (L7). By L9, `⟨h, ρ0, v⟩ ∈ precommits` and
  `⟨h, ρ1, w⟩ ∈ prevotes`, with `ρ1 > ρ0` and `w ≠ v`. C5 gives `ρ ∈ Rounds` with
  `ρ0 ≤ ρ < ρ1` and `QC(ρ, w)`. Then `ρ ∈ R` and `ρ < ρ1 = min R`: a contradiction.

So `R = {}`: no prevote certificate for `w` in any round `≥ ρ0`. A precommit certificate
`PQC(ρ, w)` with `ρ ≥ ρ0` would give `QC(ρ, w)` by (b), so there is none either. This is
`Inv_QuorumBarrier`.

(d) `NoConflict`: for `PQC(ρ1, v)` and `PQC(ρ2, w)`, order the rounds (they are naturals).
Say `ρ1 ≤ ρ2`; then `w ≠ v` would contradict (c) with `ρ0 = ρ1`, `ρ = ρ2`. `Inv_Agreement`:
C9 gives each decided value a precommit certificate, and `NoConflict` makes the values
equal. ∎

## 7. Theorem 4: every reachable state, every round

**Theorem 4.** *Under H0, H1 (with `0 ∈ Rounds`) and H2, `Spec ⇒ □J`. If moreover
`DisjunctiveFaultBound` holds, `Spec ⇒ □(NoConflict ∧ Inv_QuorumBarrier ∧ Inv_Agreement)`.*

Proof. `Spec = Init ∧ □[Next]_vars`. Theorem 1 gives `Init ⇒ J`, and Theorem 2 gives
`J ∧ [Next]_vars ⇒ J′`. The TLA proof rule INV1 gives `Spec ⇒ □J`. `DisjunctiveFaultBound` is
a constant formula, so Theorem 3 gives `□J ⇒ □(NoConflict ∧ …)` under it. ∎

The theorem holds for every finite `Rounds ⊆ Nat`, so for every number of rounds; for
every roster and every `Byzantine` set for `□J`; and for every roster and `Byzantine` set
within the disjunctive bound for safety.

## 8. Scope

What this covers:

- the canonical spec as written, including crash and resume, the unlock proof, both
  Byzantine modes (`DUMP_BYZ`), and `UNLOCK_ENABLED` either way;
- any finite roster, any `Byzantine` set (safety needs one axis within its bound), any
  `Values`, and any finite `Rounds ⊆ Nat`.

What it does not cover:

- **Machine checking.** The proof is written by hand. A TLAPS proof of the same case split
  (README section 8) would check it.
- **Assumption H1.** H1 is not an `ASSUME` of the core. A spec instance whose `Rounds`
  contains a negative number or `-1` is not covered.
- **The core's exclusions.** It does not cover external witnesses, disk rollback, joint
  restore, height advance or a dynamic roster (the core's header comment). It covers one
  height.
- **Refinement.** No refinement mapping from the Rust witness or the P5 testnet to the core
  is checked. The theorem is about the spec.
- **Liveness.** Liveness is outside it.
- **`UNSAFE_UNLOCK = TRUE`.** That setting is not safe; the control shows it.

## 9. A round and value cutoff (Argued; not used above)

Theorem 2 needs no cutoff, because it is argued for every finite `Rounds ⊆ Nat` (and, under
H1′, for `Rounds = Nat` in `proof-p08.md`). A cutoff would instead
let the TLC runs alone carry unbounded rounds, independently of the written proof. This
section states one for the local model (README section 3) and says why it does not do that
yet.

**Data independence (Argued, by inspection).** `J`, `Next` and the local model use rounds
only through `=`, `<`, `≤`, `>`, membership in `Rounds`, the sentinels `-1` and `-2`, and the
maximum in `ResumeIncompleteHeight`. There is no round arithmetic. Values are used only
through `=`, `≠` and membership in `Values`. So every order-preserving injection of rounds,
and every injection of values, maps J-states to J-states and steps to steps.

**Compression (Argued).** Take a CTI `(u, u′)` of the local model with the violated instance
`I` in `u′`. Build a smaller CTI in two steps.

1. Delete every own record of `n` except these:
   - the prevote and the precommit at `curRound[n]`;
   - the precommit at `lockedRound[n]`;
   - the greatest own value precommit (for `ResumeIncompleteHeight`);
   - the records that `I` names.

   Reset `pvProofHist[n][ρ]` to `-1` where the prevote was deleted. Keep the certificates.
   Every conjunct of `J` is preserved by deleting own records other than the lock's
   precommit, when the proof entry is reset. This is the downward closure of C2 to C8, one
   line each from the table of L5. The action stays enabled, because guards read only the
   kept records and the certificates. `I` still fails, because its universal part names
   kept records and its existential part (C5, C9) ranges over certificates, which are
   unchanged.
2. Call a round *pinned* if it is one of:
   - `curRound[n]` before and after the step;
   - `rMaxSigned[n]`;
   - `lockedRound[n]`;
   - the round of a kept record.

   Keep every pinned round. Between two consecutive pinned rounds, and above and below them,
   merge all other rounds into one, with the union of their certificates. Every comparison
   that `J` or a guard makes is between pinned rounds, or between a pinned round and a
   round in a gap. A merge is order-preserving for those, and certificates only grow, which
   is harmless by positivity (L5). The failing C5 or C9 instance in `u′` has no witness in an
   interval whose ends are pinned, so the merged gap rounds inside it have none either.

At most 6 rounds are pinned: `curRound[n]` before and after the step, `rMaxSigned[n]`, one
lock round, and the at most two rounds of `I`. The lock round counts once: when the lock is
known, C6(a) and C7 make `lockedRound[n]` the round of the greatest own value precommit,
and when it is unknown only the latter is a round. With at most one merged round in each of
the at most 7 gaps, a CTI at any `Rounds` gives one with at most `6 + 7 = 13` rounds.
Deleting the values that no kept item names leaves at most 7 values. Those are the values
of the at most five kept records, the action's value and `decided[n]`; the lock's value is
the value of a kept record.

**Why this does not close anything mechanically.** The bound (13 rounds, 7 values) is
far above what TLC reaches. The local model is complete at 3 rounds (README 5.2), and 4
rounds have no result. A tighter bound would need a per-action analysis, which is the case
split of section 3 again. Also, the local model covers every roster only through the
decomposition of README section 3, which is Argued (L4 and L5 above are its two main steps,
now proved; the projection step is not written out in full). **Status: cutoff Argued, with
the loose bound above. A cutoff that TLC can instantiate is Open.** It is not needed for
Theorem 2.
