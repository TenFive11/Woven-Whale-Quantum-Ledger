# S1-P10: the Mu historical invariant for the withdrawal modules

Date 2026-11-30. Spec: `formal/formal_p2_corrected/WovenP2_Unask.tla` (sha256 dc4c2003…b5a)
and `WovenP2_UnaskCrash.tla` (0dd4d03b…a9e5), over `WovenP2_Core.tla` (59b47c27…4a35), all
unchanged. Proof-side module: `formal/formal_p2_corrected/WovenP2_S1Mu.tla` (new; it defines
the formulas below and changes nothing it extends). Configs and logs: `p10/` next to this file.

**Labels.** The theorems below are **Argued (written)**: not independently reviewed, not
mechanically checked. The TLC runs of §8 are **Model-checked within bounds**, each at the
constants of its config, and are corroboration only. The owner's candidate stays "a candidate,
not discharged" until review; nothing here is a project claim of unbounded cross-round safety.

Sources: the owner's candidate (`.claude/state.json`, decision "Phase 3 binding decisions",
item 3), the external proof X §5 (F1 and I3Q, reviewed in `x-review.md` §2.5), and the
repository proof P (`proof.md`), whose case split is reused.

## 1. Setting

- `USpec == UInit ∧ □[UNext]_vars` (`Unask:119`); `UCSpec == UInit ∧ □[UCNext]_vars`
  (`UnaskCrash:20`), where `UCNext` adds the Core's `CrashToQuarantine` and
  `ResumeIncompleteHeight` unchanged (`UnaskCrash:15-18`).
- `Values = Question ∪ {Mu}` with `Mu ∈ Values` (`Unask:41`, `45`). Question values move by the
  Core's `HonestPrevoteValue` and `HonestPrecommitAndLock` restricted to `Question`
  (`Unask:110`, `112`); Mu by `HonestPrevoteMu` (`Unask:64-75`) and `HonestPrecommitMu`
  (`Unask:77-92`). `HonestDecide` ranges over all `Values` (`Unask:115`).
- No Byzantine action: the full Byzantine ballot is present from `UInit` (`Unask:105-106`) and
  never changes. Write `ByzFull` for that fact; it holds in every reachable state, since no
  disjunct of `UNext` or `UCNext` writes `byzPrevotes` or `byzPrecommits`.
- `RoundCertifiedFailed(r)` (RCF) by mode (`Unask:55-58`), with
  `AxisNilQuorum(A, q, r) == |(NilPrecommitters(r) ∪ Byzantine) ∩ A| ≥ q` (`Unask:52-53`) and
  `NilPrecommitters(r)` the honest Nil precommitters of `r` (`Unask:48-49`).
- `MuVotable(r) == r ≥ MU_MIN_ROUND ∧ ∀ r0 ∈ Rounds : r0 < r ⇒ RCF(r0)` (`Unask:60-62`).

Hypotheses: H0 (`CoreAssumptions` and `UnaskAssumptions`), H1′ (`Rounds ⊆ Nat ∧ 0 ∈ Rounds`;
`S1_H1`, that is H1 with `0 ∈ Rounds`, also works), H2 (`UNSAFE_UNLOCK = FALSE`). For safety only, the regime condition **MR**:

    MR == (CERT_MODE = "both" ∧ DisjunctiveFaultBound)
          ∨ (CERT_MODE = "either" ∧ |Byzantine ∩ Warp| ≤ fw ∧ |Byzantine ∩ Weft| ≤ fe)

(`MuRegime` in `WovenP2_S1Mu.tla`). `CERT_MODE = "none"` is never covered. `UNLOCK_ENABLED`,
`CRASH_ENABLED`, `DUMP_BYZ` (unused by `UNext`) and `MU_MIN_ROUND ∈ Nat` are arbitrary.

## 2. The owner's candidate, stated exactly

The ruling: "`I_ordinary` and `I_Mu`, with `PV_i(r, Mu)` implying `CertifiedFailed(k)` for all
`k < r`, and `CertifiedFailed(k)` implying no `PC(k, x)` for non-Nil `x`". Formally
(`WovenP2_S1Mu.tla`):

- `OwnerMu_PV == ∀ m ∈ prevotes : m.v = Mu ⇒ ∀ k ∈ Rounds : k < m.r ⇒ RCF(k)`. Here
  `PV_i(r, Mu)` is read as an honest prevote `⟨i, r, Mu⟩`; Byzantine Mu prevotes carry no
  obligation.
- `OwnerMu_F1 == ∀ k ∈ Rounds, x ∈ Values : RCF(k) ⇒ ¬HasPrecommitQC(k, x)`. This is X's F1
  and the module's `Inv_FailedRoundHasNoQC` (`Unask:122-124`), the same formula.
- `I_ordinary` is read as P's J with C5 restricted to question values (X's I3Q).

The two halves have different natures. `OwnerMu_PV` is a historical invariant: it is
preserved step by step (as part of `J_Mu`, §3). `OwnerMu_F1` is not preserved on its own and
needs no induction: it is a consequence of single-slot uniqueness and typing; MR is sufficient
for it (Lemma F1; necessity not shown, only counterexamples at specific constants outside MR). In `CERT_MODE = "none"` `OwnerMu_PV` still holds and `OwnerMu_F1`
fails.

## 3. The invariant `J_Mu`

`J_Mu` is P's J (`proof.md` §1.3, C1 to C9) with C5 replaced by C5Q, plus C10:

| Label | Formula | Source |
|---|---|---|
| C1 | `TypeOK` | `Core:270-284` |
| C2 | `Inv_ProofHist` | `Inductive.tla:54-60` (copied as `S1Mu_ProofHist`) |
| C3 | `Inv_SingleSlotUniqueness` | `Core:295-301` |
| C4 | `Inv_PrecommitJustified` (every value precommit, Mu included, has `QC(r, v)`) | `Inductive.tla:48-49` (copied) |
| **C5Q** | `⟨h, ρ0, x⟩ ∈ precommits ∧ ⟨h, ρ1, w⟩ ∈ prevotes ∧ ρ1 > ρ0 ∧ w ≠ x`, with `x ∈ Values`, **`w ∈ Question`** `⇒ ∃ ρ ∈ Rounds : ρ0 ≤ ρ < ρ1 ∧ QC(ρ, w)` | `Inv_PrevoteRespectsPriorPrecommitQ` (new) |
| C6 | `Inv_LockProvenance` | `Core:303-309` |
| C7 | `Inv_LockMaxPrecommit` | `Core:311-315` |
| C8 | `Inv_RoundDiscipline` | `Core:286-293` |
| C9 | `Inv_DecideProvenance` | `Core:325-327` |
| **C10** | `Inv_MuNeedsCertificates`: `∀ m ∈ prevotes ∪ precommits : m.v = Mu ⇒ MuVotable(m.r)` | `Unask:127-129` |

C10 implies `OwnerMu_PV` (drop `r ≥ MU_MIN_ROUND` and the precommit half). The barrier
(Theorem M3) uses only the prevote half; the precommit half and the `MU_MIN_ROUND` part are
carried because they are inductive at no cost. `J_Mu` with `OwnerMu_PV` in place of C10 is also
inductive by the same cases (Argued; the precommit half is never cited).

C5 itself is not an invariant of `USpec`: an honest validator that precommitted the question
may prevote Mu in a later round with no prevote certificate for Mu in between. That is by
design (`Unask:31-34`) and is a reachable state at 4 + 1 (`p10/p10_neg_c5_not_invariant.cfg`,
§8).

## 4. Lemmas

**Lemma M0 (monotonicity of certified failure).** *If `precommits ⊆ precommits~`, then for every
`r`: `RCF(r) ⇒ RCF~(r)` and `MuVotable(r) ⇒ MuVotable~(r)`.*

Proof. `NilPrecommitters(r)` is monotone in `precommits`; `Byzantine`, `Warp`, `Weft`, `qw`,
`qe` are constants; `Cardinality` is monotone on subsets of the finite axis (H0, `FS_Subset`).
So each `AxisNilQuorum` is monotone, hence each `CASE` arm, hence RCF (the `"none"` arm is
constantly `TRUE`). `MuVotable` is a conjunction of a constant comparison and a universal over
a fixed set of RCF instances. ∎

This is the step X leaves implicit (gap G4 of `x-review.md`).

**Lemma M1 (locality and positivity, extending P's L5).** For honest `m`, let `J_Mu,m` be the
per-validator part of `J_Mu` as in P's L5, with C5Q in place of C5 and C10 restricted to the
records of `m`. If `u` and `u~` give `m` the same components and the same own records, both
satisfy C1, every certificate of `u` is one of `u~`, and `precommits_u ⊆ precommits_u~`, then
`J_Mu,m(u) ⇒ J_Mu,m(u~)`.

Proof. P's L5(b) for C1 to C4 and C6 to C9; C5Q has the same shape as C5 (the extra
`w ∈ Question` is a constant condition). C10 for `m` reads the own records of `m` (equal) and
`MuVotable` in the consequent, which grows by Lemma M0. ∎

## 5. Theorems

**Theorem M1 (`UInit ⇒ J_Mu`).** *Under H0 and H1′.* `UInit` (`Unask:95-106`) is the Core's
`Init` except for the Byzantine sets, which equal `FullByz`, the type set of C1. Every honest
conjunct is as in P's Theorem 1; C5Q and C10 quantify over honest records, of which there are
none. ∎

**Theorem M2 (`J_Mu` is inductive).** *Under H0, H1′ and H2, in every `CERT_MODE` and for every
`Byzantine` set: `J_Mu ∧ [UCNext]_vars ⇒ J_Mu′`. Since every `UNext` step is a `UCNext` step,
the same holds for `UNext`.*

Proof. A stuttering step keeps `vars`. Otherwise the step is one of the disjuncts below. As in
P (`proof.md` §2, "Use"), Lemma M1 reduces each honest action of `n` to C1′, the domain of
`pvProofHist′`, and `J_Mu,n(t)`; the precondition `precommits ⊆ precommits′` holds because no
action removes a record (P's L4, and `Unask:71`, `87` add one).

- **A1 `HonestPrevoteValue(n, v, vr)`, `v ∈ Question`** (`Core:115-133`). C1′ to C4′, C6′ to
  C9′: P's A1 verbatim. **C5Q′**: a new instance must use the new prevote `⟨n, r, v⟩`, with
  `v ∈ Question`; the precommit `⟨n, ρ0, x⟩` may have `x = Mu`. P's A1 × C5 argument applies
  unchanged, because it uses only C7 (`ρ0 ≤ rl`), C6(a) (`QC(rl, u)` and the lock's precommit),
  C8(d) (`rl < r`) and the guard disjuncts D1 to D3; none depends on the value of the lock.
  D1 is excluded by C7 and `ρ0 ≥ 0`; D2 (`u = v`) gives the witness `rl`, with
  `ρ0 ≤ rl < r` and `QC(rl, v)`; D3 gives `vr`; D4 is false by H2. **C10′**: no Mu record is added; old ones by M0 (precommits
  unchanged).
- **A2 `HonestPrevoteNil(n)`** (`Core:135-144`): P's A2. C5Q′: the new record has value Nil.
  C10′: M0.
- **A3 `HonestPrecommitAndLock(n, v)`, `v ∈ Question`** (`Core:146-169`): P's A3, which uses
  only the guards `QC(r, v)` and `OwnPrecommit(n, r) = ABSENT`, its F1 and F2, H0 and H1′.
  C5Q′: a new instance would need an own prevote above `r`; there is none (F2). C10′: the new
  record is not Mu; old Mu records by M0 (precommits grew).
- **A4 `HonestPrecommitNil(n)`** (`Core:171-180`): P's A4. C10′: the new Nil precommit can
  only enlarge `NilPrecommitters(r)`; M0.
- **A5 `HonestAdvanceRound`, A6 `HonestDecide` (any `v ∈ Values`, Mu included), A7
  `CrashToQuarantine`, A8 `ResumeIncompleteHeight`** (`Core:182-224`): P's A5 to A8. In A8, L3
  recovers a Mu lock like any value (`Mu ∈ Values`; `Core:208`), and under H1′ the maximum
  exists by C8(c) (`proof-p08.md` §2, U3). C10′: no record changes.
- **A12 `HonestPrevoteMu(n)`** (`Unask:64-75`). Guard: `lockedVal[n] ≠ LockedUnknown`,
  `step[n] = "PROPOSE"`, `OwnPrevote(n, r) = ABSENT`, `MuVotable(r)`. Effect: `prevotes ∪
  {⟨n, r, Mu⟩}`, `pvProofHist[n][r] = -1`, `rMaxSigned[n] = r`, `step[n] = "PREVOTE"`.
  - C1′: `Mu ∈ Values`, `r ∈ Rounds`. C3′: the guard and P's L2(i).
  - C2′: (a) `-1` is in the range; (b) at `r` the entry is `-1`; other rounds unchanged.
  - C4′, C6′, C7′, C9′: frame (no precommit, lock or decision changes; certificates grow).
  - C5Q′: the new prevote's value is `Mu ∉ Question`, so it is not the prevote of any C5Q
    instance; old instances keep their witnesses (P's L1).
  - C8′: as P's A1 (F1, F2).
  - C10′: the new record has `MuVotable(r)` by the guard, and `precommits′ = precommits`, so
    `MuVotable′(r)`. Old Mu records: unchanged precommits.
- **A13 `HonestPrecommitMu(n)`** (`Unask:77-92`). Guard: `lockedVal[n] ≠ LockedUnknown`,
  `step[n] = "PREVOTE"`, `OwnPrecommit(n, r) = ABSENT`, `OwnPrevote(n, r) = Mu`,
  `QC(r, Mu)`, `r > lockedRound[n]`, `MuVotable(r)`. Effect: `precommits ∪ {⟨n, r, Mu⟩}`,
  lock `(Mu, r)`, `rMaxSigned[n] = r`, `step[n] = "PRECOMMIT"`.
  - C1′ to C4′, C6′ to C9′: P's A3 with `v = Mu`, since P's A3 uses only `QC(r, v)`,
    `OwnPrecommit(n, r) = ABSENT`, F1, F2, H0 and H1′, all present here.
  - C5Q′: a new instance needs an own prevote above `r`; none (F2).
  - C10′: the new record: `MuVotable(r)` in `s`, so `MuVotable′(r)` by M0. Old Mu records: M0.

No other disjunct exists in `UCNext`. `ByzFull` is preserved by every disjunct. ∎

The theorem uses neither the fault bound nor any property of `CERT_MODE` beyond Lemma M0. It
holds in `"none"` as well; what fails there is F1.

**Lemma F1 (a certified-failed round decides nothing).** *Assume C1, C3 and MR. For every
`k ∈ Rounds` and `x ∈ Values`: `RCF(k) ⇒ ¬HasPrecommitQC(k, x)`.*

Proof. Choose an axis `A` with `|Byzantine ∩ A| ≤ f_A` and `AxisNilQuorum(A, q_A, k)`:

- `"both"`: RCF gives Nil quorums on both axes; MR gives an axis within its bound; take it.
- `"either"`: RCF gives a Nil quorum on some axis; MR puts both axes within their bounds.

Suppose `HasPrecommitQC(k, x)`. Let `N = (NilPrecommitters(k) ∪ Byzantine) ∩ A` and
`S = PrecommitSigners(k, x) ∩ A`. Both have at least `q_A` members, so
`|N ∩ S| ≥ 2q_A − |A|`, and removing at most `f_A` Byzantine members leaves at least
`2q_A − |A| − f_A ≥ 1` (P's L6) honest `h ∈ N ∩ S`. Since `h ∉ Byzantine`,
`h ∈ NilPrecommitters(k)`, so `⟨h, k, Nil⟩ ∈ precommits` (`Unask:48-49`); and by P's L9 (C1),
`⟨h, k, x⟩ ∈ precommits`. C3 gives `x = Nil`, against `x ∈ Values` and `Nil ∉ Values` (H0). ∎

The over-count of Byzantine identities as Nil signers (`Unask:51-53`) only enlarges `N`, and the
count already removes every Byzantine member of `A`, so F1 holds under that adversarial
maximum. With authenticated Nil certificates, where a Byzantine identity counts only if it
signed, the certified set is smaller, so F1 holds a fortiori.

**Theorem M3 (barrier and agreement).** *Under H0, H1′ and MR: `J_Mu ⇒ Inv_QuorumBarrier ∧
NoConflict ∧ Inv_Agreement`.*

Proof. MR implies `DisjunctiveFaultBound` (in the `"either"` arm both axes are within bound).
Fix a safe axis `A`. Assume `J_Mu`.

(b) `PQC(ρ0, v) ⇒ QC(ρ0, v)`: P's Theorem 3(b) (L8, L9, C4; C4 covers Mu precommits).

(c) Let `PQC(ρ0, v)` and `w ≠ v`, and suppose `R = {ρ ∈ Rounds : ρ ≥ ρ0 ∧ QC(ρ, w)}` is
nonempty. Let `ρ1` be its least element (well-ordering of `Nat`).

- `ρ1 = ρ0`: P's case (L7, L9, C3 with (b)).
- `ρ1 > ρ0` and `w ∈ Question`: P's case with C5Q in place of C5. The honest common signer
  `h` (L7) has `⟨h, ρ0, v⟩ ∈ precommits` and `⟨h, ρ1, w⟩ ∈ prevotes` (L9); C5Q applies
  because `w ∈ Question`, and gives `ρ ∈ R` with `ρ < ρ1`: contradiction.
- `ρ1 > ρ0` and `w = Mu`: L8 gives an honest `h ∈ A` with `⟨h, ρ1, Mu⟩ ∈ prevotes` (L9). C10
  gives `MuVotable(ρ1)`; `ρ0 ∈ Rounds` and `ρ0 < ρ1`, so `RCF(ρ0)`. Lemma F1 gives
  `¬PQC(ρ0, v)`: contradiction. (This case does not need the minimality of `ρ1`.)

So `R = {}`, and by (b) there is no `PQC(ρ, w)` with `ρ ≥ ρ0` either: `Inv_QuorumBarrier`.

(d) `NoConflict` and `Inv_Agreement` as in P's Theorem 3(d), with C9. ∎

**Theorem M4.** *Under H0, H1′, H2 and MR: `USpec ⇒ □(J_Mu ∧ Inv_QuorumBarrier ∧ NoConflict ∧
Inv_Agreement)`, and the same for `UCSpec`.* INV1 with Theorems M1 and M2, then Theorem M3
under the constant formula MR. ∎

## 6. Unbounded rounds for P10

No step of M0 to M4 uses finiteness of `Rounds`: the least element of (c) exists in `Nat`; the
`Resume` maximum exists by C8(c); `MuVotable` quantifies over `{r0 ∈ Rounds : r0 < r}`. So
Theorem M4 holds for `Rounds = Nat` directly (Route D of `proof-p08.md`). Route F also applies,
with guard rows G10 (`MuVotable`) and G12 (`UInit`'s infinite ballot) of `proof-p08.md` §3.3.

## 7. Exact conditions

| Condition | Covered | Why, or evidence against |
|---|---|---|
| `CERT_MODE = "both"`, at least one axis within its bound | **Yes** | Lemma F1 on the safe axis |
| `CERT_MODE = "both"`, both axes over | No | the base protocol is already unsafe there (Regime 3, `formal/tlc/README.md`) |
| `CERT_MODE = "either"`, both axes within bound | **Yes** | Lemma F1 on the certifying axis |
| `CERT_MODE = "either"`, one axis over | No | F1 fails; Agreement violated: archive `unask_4x1_r2_either_agreement.cfg` (15 states), `unask_4x4_r2_either_agreement.cfg` (20 states); here `p10/p10_neg_either_w34_*.cfg` |
| `CERT_MODE = "none"` | No | F1 fails; Agreement violated: archive `unask_4x1_none_agreement.cfg` (18 states), `unask_4x4_none_agreement.cfg` (23 states); here `p10/p10_neg_none_*.cfg`. `J_Mu` stays inductive (Theorem M2) |
| `UNSAFE_UNLOCK = TRUE` (H2 false) | No | C5Q is not inductive (P's control `ind_local_J3_r2_v2_unsafe.cfg`; here `p10/p10_neg_unsafe_jmu.cfg`); Agreement violated (archive `p2_1x1_unsafe.cfg` for the Core; here `p10/p10_neg_unsafe_agreement.cfg`) |
| `UNLOCK_ENABLED` either value | Yes | the proof uses no unlock guard beyond D3 |
| Crash and resume (`UCSpec`, `CRASH_ENABLED = TRUE`) | **Yes** | A7, A8. A crashed validator is not Byzantine and its records stay (`Core:205`); the fault bound counts `Byzantine` only, and a quarantined validator signs nothing (`Core:122`, `138`, `154`, `174`; `Unask:67`, `80`) |
| Crash that loses or rolls back the record history | No | outside the Core (`Core:21-22`); it would break C3 |
| Weak certificates (from the voter's lock round on, `WovenP2_UnaskWeak.tla`) | No | different `MuVotable`; Agreement violated: archive `unaskweak_1x1_r4_either.cfg` (25 states) |
| Local cap (`WovenP2_LocalCap.tla`), `Mu5Fixed.tla` | No | different transition systems; archive counterexamples `localcap_1x1_K1`, `localcap_1x1_K5`, `localcap_4x1_K1_guard` (`formal/tlc/README.md`) |
| `MU_MIN_ROUND` | any natural | only in C10, carried along |
| Partial Byzantine ballots | Argued only | `USpec` fixes the full ballot. Theorems M2 and M3 read the Byzantine sets only through C1 typing and through certificates in consequents, so adding the Core's single-record Byzantine actions to `UCNext` would be covered by P's A9, A10 (Argued; not modelled) |

The archive's counterexample logs were not in the repository; their results are recorded in the
tables of `formal/tlc/README.md` and `docs/research/rule-of-five-and-unasking.md` §8. Three of
them were re-run today and their logs are now in `p10/` (§8, last table); the 4 + 4 and
local-cap counterexamples were not re-run.

## 8. Bounded TLC corroboration

Module `WovenP2_S1Mu.tla`; each run `nice -n 19 WORKERS=1 timeout 1800
formal/tlc/run_core.sh WovenP2_S1Mu.tla ../../docs/research/probes/s1-induction/p10/<cfg>`
(TLC 2.19, from the pinned `tla2tools.jar`), log `p10/<cfg>.log`. `Values = {q, mu}` unless
stated; `MU_MIN_ROUND = 1`. "Complete" means TLC finished with an empty queue. Label for every
pass: **Model-checked within bounds** at those constants; none is a proof.

| Config | What | TLC result | Distinct states | Time |
|---|---|---|---|---|
| `p10_ind_1x1_r2_both.cfg` | P10 induction (CTI search): IndInitMu, UCNext, 1 + 1, no Byzantine, two rounds, crash on, both. | No error; complete | 120877 | 45s |
| `p10_ind_1x1_r2_both_mutant.cfg` | P10 induction control, MUST FAIL: HonestPrevoteMu without its MuVotable guard. | Invariant JMu is violated; trace of 2 states: `w1` prevotes Mu in round 0, caught by the `r ≥ MU_MIN_ROUND` conjunct of C10, not by the certificate half | 120878 | 41s |
| `p10_ind_1x1_r2_both_mutant_cert.cfg` | P10 induction control, MUST FAIL: HonestPrevoteMu keeps r >= MU_MIN_ROUND and drops only the certificate half of MuVotable. | Invariant JMu is violated; trace of 2 states: `e1` prevotes Mu in round 1 with round 0 not certified failed (certificate half of C10) | 120878 | 41s |
| `p10_ind_1x1_r2_none.cfg` | P10 induction (CTI search), CERT_MODE none: JMu is expected to stay inductive; F1 is what fails in this mode. | No error; complete | 164362 | 56s |
| `p10_ind_1x1_r3_both.cfg` | P10 induction (CTI search): 1 + 1, no Byzantine, three rounds, crash on, both. | **No result**: the 1800 s timeout stopped TLC while it was still computing initial states (4,194,304 computed; no successor checked) | — | 30 min |
| `p10_ind_1x1e_r2_both.cfg` | P10 induction (CTI search): 1 + 1, {e1} (Weft over its bound; one honest validator), two rounds, crash on, both. | No error; complete | 549 | 00s |
| `p10_ind_1x1e_r2_either.cfg` | P10 induction (CTI search): 1 + 1, {e1} (one honest validator), either (an excluded regime): JMu is expected to stay inductive. | No error; complete | 644 | 00s |
| `p10_ind_2x1e_r2_both.cfg` | P10 induction (CTI search): 2 + 1, {e1}, two honest validators, two rounds, crash on, both. | No error; complete | 60713 | 42s |
| `p10_neg_c5_not_invariant.cfg` | P10 control, MUST FAIL: the repository's J (with the full C5) is not an invariant of USpec; Mu prevotes need C5Q. | Invariant J3Core is violated; trace of 8 states | 3699 | 02s |
| `p10_neg_either_w34_agreement.cfg` | P10 negative control, MUST FAIL: CERT_MODE either with Warp over its bound ({w3, w4}); Inv_Agreement. | Invariant Inv_Agreement is violated; trace of 15 states | 72350 | 06s |
| `p10_neg_either_w34_f1.cfg` | P10 negative control, MUST FAIL: CERT_MODE either with Warp over its bound; F1 (OwnerMu_F1). | Invariant OwnerMu_F1 is violated; trace of 7 states | 1027 | 01s |
| `p10_neg_either_w34_jmu.cfg` | P10 control, expected to HOLD: same model; JMu and OwnerMu_PV are mode-independent, only F1 fails. | No error; complete | 104464 | 15s |
| `p10_neg_none_agreement.cfg` | P10 negative control, MUST FAIL: CERT_MODE none, 1 + 1, no Byzantine, crash on; Inv_Agreement. | Invariant Inv_Agreement is violated; trace of 13 states | 10024 | 01s |
| `p10_neg_none_f1.cfg` | P10 negative control, MUST FAIL: CERT_MODE none; F1 (OwnerMu_F1). | Invariant OwnerMu_F1 is violated; trace of 5 states | 164 | 00s |
| `p10_neg_none_jmu.cfg` | P10 control, expected to HOLD: CERT_MODE none; JMu and OwnerMu_PV still hold. | No error; complete | 10484 | 02s |
| `p10_neg_unsafe_agreement.cfg` | P10 negative control, MUST FAIL: UNSAFE_UNLOCK = TRUE (H2 false), two question values, CERT_MODE both; Inv_Agreement. | Invariant Inv_Agreement is violated; trace of 13 states | 20847 | 02s |
| `p10_neg_unsafe_jmu.cfg` | P10 negative control, MUST FAIL: UNSAFE_UNLOCK = TRUE; JMu (C5Q). | Invariant JMu is violated; trace of 6 states | 753 | 01s |
| `p10_u_4x1_w4_r2_either.cfg` | P10 positive: USpec, 4 + 1, {w4}: both axes within bound; CERT_MODE either. | No error; complete | 850094 | 03min |
| `p10_uc_1x1_r3_both.cfg` | P10 positive: UCSpec, 1 + 1, no Byzantine, three rounds, crash on, CERT_MODE both. | No error; complete | 219796 | 32s |
| `p10_uc_1x1_r3_either.cfg` | P10 positive: UCSpec, 1 + 1, no Byzantine (both axes safe), three rounds, crash on, CERT_MODE either. | No error; complete | 380244 | 58s |
| `p10_uc_1x1e_r3_both.cfg` | P10 positive: UCSpec, 1 + 1, {e1}: Weft over its bound, Warp within (one honest validator); three rounds; crash on; CERT_MODE both. | No error; complete | 866 | 01s |
| `p10_uc_4x1_w34_r2_both.cfg` | P10 positive: UCSpec, 4 + 1, {w3, w4}: Warp over its bound, Weft within; crash on; CERT_MODE both. | No error; complete | 543144 | 01min |

Archive counterexamples, re-run today from their existing configs in `formal/formal_p2_corrected/`
(unchanged) with the same command and module named; logs `p10/archive_<cfg>.log`. Each trace
length equals the one recorded in `formal/tlc/README.md`.

| Config (module) | Variant | TLC result | Distinct states at the stop | Time |
|---|---|---|---|---|
| `unask_4x1_r2_either_agreement.cfg` (`WovenP2_Unask.tla`) | `either`, Warp over its bound | `Inv_Agreement` violated; trace of 15 states | 72350 | 7 s |
| `unask_4x1_none_agreement.cfg` (`WovenP2_Unask.tla`) | `none` | `Inv_Agreement` violated; trace of 18 states | 939039 | 77 s |
| `unaskweak_1x1_r4_either.cfg` (`WovenP2_UnaskWeak.tla`) | weak rule (certificates from the voter's lock round on), four rounds | `Inv_Agreement` violated; trace of 25 states | 3986808 | 202 s |

Reading the controls: in both excluded certificate regimes TLC finds F1 and Agreement violated
while `J_Mu` and `OwnerMu_PV` hold on every reachable state of the same model. That is the
split the proof predicts: the historical half of the candidate is mode-independent, and the
regime enters only through F1. Unsafe unlock breaks `J_Mu` itself (C5Q).

Planted faults. The first (`MutPrevoteMu`, the whole `MuVotable` guard removed) is caught at
round 0 by the `r ≥ MU_MIN_ROUND` conjunct of C10, which the barrier never uses; it does not
show that the certificate half is load-bearing. The second (`MutPrevoteMuCert`, added after the
independent review, `.superpowers/sdd/2026-11-30-phase3/s1-independent-review.md` P10-G2) keeps
`r ≥ MU_MIN_ROUND` and drops only the certificate quantifier; the induction run catches it in
round 1 through the certificate half of C10. So the CTI search is sensitive to the
safety-relevant half.

Scope of the induction evidence. The generator fixes the full Byzantine ballot
(`IndInitMu == ByzFull ∧ …`, `WovenP2_S1Mu.tla`). That is exactly the Byzantine state of every
reachable state of `USpec` and `UCSpec`, but it means the `p10_ind_*` runs corroborate Theorem
M2 only on states with the full ballot, not "for every Byzantine set" as M2 is stated. The
written argument covers every set; `WovenP2_Inductive.tla:35-39` records why full sets can hide
counterexamples to induction in general.
