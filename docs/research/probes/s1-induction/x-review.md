# Review of the external S1 proof (X), and its map to the repository proof (P)

Date 2026-11-30. Reviewer: the S1 research track (not independent of the P08 and P10 texts
written alongside this review; it is independent of both X and P).

- (X): `docs/research/external/2026-11-30-four-deliverables-v2/original/01_S1_fixed_roster_proof.md`,
  owner-supplied, read as untrusted mathematical content. Not edited.
- (P): `docs/research/probes/s1-induction/proof.md` with `README.md` and
  `formal/formal_p2_corrected/WovenP2_Inductive*.tla`. Not edited.
- Modules at main, checked byte-for-byte against the hashes X names (sha256 measured today):
  `WovenP2_Core.tla` 59b47c27…4a35, `WovenP2_Unask.tla` dc4c2003…b5a, `WovenP2_UnaskCrash.tla`
  0dd4d03b…a9e5. All three match.

Labels: **Valid** (the step is correct as written against the module text), **Gap** (the
conclusion is right but a step or a precise statement is missing; the repair is named),
**Error** (the step is false). Nothing here is mechanically checked. The review itself is
**Argued (written)**.

## 1. Verdict

**No Error.** Every per-action claim of X matches the action definitions at main. The
quorum lemmas, the least-round barrier and F1 are valid. Five Gaps, none of which changes a
conclusion:

1. **G1.** I1 to I4 are written partly as properties of the history ("newly cast",
   "following", "nondecreasing") and without a typing conjunct, so as written they are not a
   state predicate and cannot be checked for inductiveness. Adding the Core's `TypeOK` and
   `Inv_RoundDiscipline` repairs it: the result is P's J without C2, and C2 is not used for
   any other conjunct in P's case split.
2. **G2.** "Every finite execution prefix has finitely many recorded votes" is false for
   `Rounds = Nat` with `DUMP_BYZ = TRUE` and in every Unask behaviour: the Byzantine ballot
   is infinite from the dump or from `UInit`. Only the honest records are finite, and only
   that is used.
3. **G3.** The finite-prefix step ("take Rounds = {0..R} ..., then use the same proof on
   finite prefixes") is asserted, not shown. A prefix of the `Rounds = Nat` instance is not
   literally a behaviour of the `{0..R}` instance (`pvProofHist` has domain `Rounds`,
   `FullByz` ranges over `Rounds`), and two guards read `Rounds` as a whole. Repaired in
   `proof-p08.md`, which also shows the direct proof over `Nat` needs no prefix argument.
4. **G4.** The Mu barrier uses a Mu guard evaluated when the vote was cast in a later state.
   That needs `MuVotable` to be monotone in the history, which X does not state. It is true
   (Lemma M0 of `proof-p10.md`).
5. **G5** (minor). In the `HonestPrevoteValue` case X uses "ℓ.round < r" without a reason;
   it is `Inv_RoundDiscipline` (d) (`WovenP2_Core.tla:291-293`).

## 2. Step-by-step review against the modules

### 2.1 Setting (X §1)

| # | X's claim | Check | Label |
|---|---|---|---|
| S1 | Module hashes | sha256 of the three files at main equal the hashes X names | Valid (measured) |
| S2 | "Every finite execution prefix has finitely many recorded votes" | Honest records: `Init` has none (`Core:108-109`) and each step adds at most one (`Core:129`, `141`, `164`, `177`; `Unask:71`, `87`). Byzantine records: `ByzantineDump` sets them to `FullByz` over all of `Rounds` in one step (`Core:243`, `247-253`); `UInit` starts with the full ballot (`Unask:105-106`). With `Rounds = Nat` both are infinite | **Gap G2** |
| S3 | Finite-prefix extension to unbounded rounds | Not written out; needs a projection and a guard audit (`proof-p08.md` §3) | **Gap G3** |
| S4 | `f_A = floor((n_A-1)/3)`, `q_A = n_A - f_A` | `Core:47-50` | Valid |
| S5 | One safe axis suffices | `DisjunctiveFaultBound` (`Core:52-53`) | Valid |
| S6 | Byzantine identities fixed; authentication binds a vote to one identity and slot; histories append-only; crashes never erase | `Byzantine` is a constant; Byzantine records carry `s ∈ Byzantine` (`Core:228`, `236`, `243`); no action removes a record; `CrashToQuarantine` leaves both record sets unchanged (`Core:205`). Authentication itself is a modelling assumption, not a formula | Valid (as a reading of the model) |

### 2.2 Invariants I1 to I4 (X §2): are they stated precisely enough to be inductive?

| Inv | X's content | Module counterpart | Label |
|---|---|---|---|
| I1 | at most one vote of each kind per round | `Inv_SingleSlotUniqueness` (`Core:295-301`) | Valid |
| I1 | "newly cast votes have nondecreasing round numbers"; "a new prevote follows any vote in a strictly earlier round" | A property of behaviours. Its state form is `Inv_RoundDiscipline` (`Core:286-293`): `rMaxSigned ≤ curRound`, every own record at most `rMaxSigned`, and in `PROPOSE` (not quarantined) every own record below `curRound`. X's "Round discipline justification" paragraph describes exactly this, informally | **Gap G1** |
| I1 | "an honest precommit is preceded by its own prevote in that round" | True in reachable states (`step = "PREVOTE"` is set only by a prevote, `Core:132`, `143`, `Unask:74`; `AdvanceRound` and `Resume` reset to `PROPOSE`, `Core:187`, `223`), but not a Core invariant and not used by any later step of X | Valid, unused |
| I2 | every honest value precommit has `PV(r, x)` | `Core:308-309` (= `Inv_PrecommitJustified`, `Inductive.tla:48-49`) | Valid |
| I2 | active lock = highest historical value precommit, else `(Nil, -1)` | `Inv_LockProvenance` (a) (`Core:304-307`) and `Inv_LockMaxPrecommit` (`Core:311-315`); "else `(Nil, -1)`" also needs the lock equivalences of `TypeOK` (`Core:281-284`), which X never states | Valid content; **Gap G1** (no typing conjunct) |
| I2 | quarantined validators cast no votes | every voting guard has `lockedVal[n] # LockedUnknown`: `Core:122`, `138`, `154`, `174`; `Unask:67`, `80` (and `AdvanceRound`, `Core:184`). `HonestDecide` (`Core:190-197`) has no such guard: a quarantined validator can still decide. A decision is not a vote, so the claim stands | Valid |
| I3 | honest prevote for `w` at `r` after own value precommit for `v ≠ w` at `r0 < r` has `PV(k, w)`, `r0 ≤ k < r` | `Inv_PrevoteRespectsPriorPrecommit` (`Core:317-323`), with "following" read as "both records present and `r > r0`", which is the Core's state form | Valid |
| I4 | every honest decision has a historical `PC` | `Inv_DecideProvenance` (`Core:325-327`); evidence does not disappear because no action removes a record | Valid |

What I1 to I4 lack for inductiveness: (i) a typing conjunct. L2 and L3 use "an honest signer
in a certificate is an honest record", which needs `byzPrevotes`, `byzPrecommits` to be typed
with signers in `Byzantine` and `prevotes`, `precommits` with signers in `Honest`
(`Core:276-279`). The sentinel steps (`-1`, `-2` are not rounds) need it too. (ii) The state
form of the round discipline. With `TypeOK` and `Inv_RoundDiscipline` added, I1 to I4 are
exactly the conjuncts C1, C3 to C9 of P's J, which is P's J without C2 (`Inv_ProofHist`).
C2 can be dropped: in P's case split (`proof.md` §3) C2 is used only to prove C2′ itself (A1
and A2); no other cell cites it. So "I1 to I4 plus `TypeOK` plus `Inv_RoundDiscipline`" is
inductive by P's Theorem 2 with C2 deleted from every row (Argued, by reading the 9 × 11
table of `proof.md:407-419`).

**Base case.** `Init` (`Core:102-113`) and `UInit` (`Unask:95-106`) give empty honest
histories, locks `(Nil, -1)`, `rMaxSigned = -1`, `decided = Nil`. Valid. X's remark that only
the Byzantine histories are prepopulated in `UInit` is correct.

### 2.3 Per-action preservation (X §2, bullets)

| Action (file:line) | X's argument | Check | Label |
|---|---|---|---|
| `HonestPrevoteValue` (`Core:115-133`) | `PROPOSE` and `OwnPrevote = ABSENT` prevent duplicate and lower-round votes | `Core:123-124`; with `Inv_RoundDiscipline` (d) every own record is below `curRound` | Valid |
| same | lock ℓ has ℓ.round ≥ r0 by I2; absent lock impossible | `Inv_LockMaxPrecommit`; the first disjunct `u = Nil ∧ rl = -1` (`Core:125`) would give `r0 ≤ -1`, impossible for a round ≥ 0 | Valid |
| same | ℓ.value = w: ℓ.round > r0, `PV(ℓ.round, w)`, ℓ.round < r | second disjunct (`Core:126`); `PV` by `Inv_LockProvenance` (`Core:307`); ℓ.round ≠ r0 by single slot; ℓ.round < r is `Inv_RoundDiscipline` (d) (`Core:291-293`), not stated by X | Valid; **Gap G5** |
| same | ℓ.value ≠ w: `PriorRoundUnlockProofValid` gives `PV(k, w)`, ℓ.round ≤ k < r | `Core:93-100`, `127` | Valid |
| same | `UNSAFE_UNLOCK` disabled | fourth disjunct (`Core:128`) is false under H2 | Valid |
| `HonestPrevoteNil` (`Core:135-144`) | same slot guards, no lock change | `Core:139-140`, `144` | Valid |
| `HonestPrecommitAndLock` (`Core:146-169`) | appends one PC, sets lock to it; no later own prevote exists | guards `Core:155-158`; effect `164-166`; no own prevote above `r` by `Inv_RoundDiscipline` (a, b). The lock is the new highest: `r > rl` (`Core:158`) and `Inv_LockMaxPrecommit` | Valid |
| `HonestPrecommitNil` (`Core:171-180`) | lock and I3 kept | `Core:180` | Valid |
| `HonestAdvanceRound` (`Core:182-188`) | strictly increases the round, `PROPOSE`, no history change | `Core:185-188` | Valid |
| `HonestDecide` (`Core:190-197`) | needs `HasPrecommitQC`, `decided = Nil` | `Core:193-194` | Valid |
| `CrashToQuarantine` (`Core:199-205`) | lock becomes unknown; histories, `rMaxSigned`, decisions kept | `Core:203-205` (`step` is also kept; no vote is enabled while quarantined) | Valid |
| `ResumeIncompleteHeight` (`Core:207-224`) | exact latest value precommit from history; `rResume > rMaxSigned` | `Core:208-213`, `219`. The `CHOOSE` maximum exists because own value precommit rounds are bounded by `rMaxSigned[n]` (`Inv_RoundDiscipline` (c)), hence finite; X leans on "finitely many recorded votes", which is true for honest records | Valid |
| Byzantine actions (`Core:226-253`) | only Byzantine records; certificates only grow | `Core:229-232`, `237-240`, `249-253` | Valid (the dump is an action of `Spec` when `DUMP_BYZ = TRUE`, so it must be covered; it is, by monotonicity) |
| Stuttering | unchanged | — | Valid |
| Mu actions (`Unask:64-92`) | same phase and slot guards; Mu precommit needs a current `PV(r, Mu)` and moves the lock up | `Unask:68-70`, `81-86`, `88-89` | Valid |

### 2.4 Lemmas and theorem (X §3, §4)

| # | Claim | Check | Label |
|---|---|---|---|
| L1 | two quorums meet in an honest validator of the safe axis; exact bound `|B ∩ A*| < 2q − n` | `|U ∩ V ∩ A| ≥ 2q − n = n − 2f ≥ f + 1`; the stated exact bound is the condition under which the counting guarantees an honest member | Valid |
| L2 | same-round `PV` uniqueness; same for `PC`; `PC(r, x) ⇒ PV(r, x)` | Uniqueness: an honest common signer would hold two records in one slot, against `Core:295-301`. `PC ⇒ PV`: a quorum has `q − f ≥ 1` honest members on the safe axis; an honest signer of a certificate is an honest record because `byzPrecommits` signers are Byzantine (`Core:279`, typing: see G1); its precommit has `PV` by `Core:308-309`. "Works even if its own prevote was Nil": the first precommit disjunct allows `pv = Nil` (`Core:159-160`) | Valid |
| L3 | least conflicting `PV` round over all values gives a contradiction | The set `{r ≥ r0 : ∃ y ≠ x : PV(r, y)}` is a set of naturals; a nonempty one has a least element by well-ordering (no finiteness needed). `r = r0`: L2. `r > r0`: an honest `h` signed `PC(r0, x)` and `PV(r, y)`; I3 gives `PV(k, y)` with `r0 ≤ k < r`, against minimality. The appeal to I1 ("cast after") is not needed with the state form of I3, and does no harm | Valid |
| Thm | any two `PC` agree; decisions agree via I4; `Inv_QuorumBarrier`, `Inv_Agreement` for every finite prefix | follows from L3, L2 and I4. The barrier is exactly `Core:338-341` | Valid for every `Rounds ⊆ Nat` |
| Thm | "with no round cutoff" | needs G3 repaired | **Gap G3** |

### 2.5 The Mu extension (X §5), against `WovenP2_Unask.tla` and `WovenP2_UnaskCrash.tla`

| # | Claim | Check | Label |
|---|---|---|---|
| U1 | regimes: `CERT_MODE = "both"`, or `"either"` with both axes within bound | `RoundCertifiedFailed` (`Unask:55-58`) | Valid; matches the archive (`formal/tlc/README.md`, withdrawal table) |
| U2 | "the source counts Byzantine identities as available Nil signers" | `AxisNilQuorum` counts `(NilPrecommitters(r) ∪ Byzantine) ∩ axis` (`Unask:52-53`); `NilPrecommitters` reads only honest `precommits` (`Unask:48-49`) | Valid |
| F1 | certified-failed round has no value `PC` | On an axis `A` within its bound, the Nil set and the `PC` signer set have at least `q_A` members each on `A`, so at least `2q_A − |A| − f_A ≥ 1` honest common members. An honest member of the Nil set is in `NilPrecommitters(r)` (it is not Byzantine), so it precommitted Nil; an honest `PC` signer precommitted the value. Single slot (`Core:299-301`) is contradicted. The Byzantine over-count only enlarges the Nil set, and the count removes every Byzantine member, so the bound holds "with the adversarial maximum". In `"both"` take the safe axis; in `"either"` the certifying axis must be safe, hence both axes. "Assembled later": F1 is a state predicate, and both sides are monotone | Valid |
| U3 | I1, I2, I4 survive the two Mu actions | `HonestPrevoteMu` (`Unask:64-75`): slot guards, `pvProofHist[n][r] = -1`; `HonestPrecommitMu` (`Unask:77-92`): `HasPrevoteQC(r, Mu)`, `r > lockedRound[n]`, lock set to `(Mu, r)` | Valid |
| U4 | crash recovery treats Mu like any value | `Mu ∈ Values` (`Unask:41`); `Resume` filters `m.v ∈ Values` (`Core:208`); `UCNext` adds the Core crash actions unchanged (`UnaskCrash:15-18`) | Valid |
| U5 | I3 is not invariant for Mu prevotes | **Model-checked within bounds** (violation found): config `p10/p10_neg_c5_not_invariant.cfg`, log `p10/p10_neg_c5_not_invariant.log`, `J3Core` violated in 8 states: `w1` precommits `q` in round 0, `e1` precommits Nil, round 0 is certified failed on Weft, `w1` prevotes Mu in round 1 with no `PV(·, Mu)` in `[0, 1)` | Valid |
| U6 | I3Q (I3 for a later question value) preserved as in the core | new question prevotes come only from `HonestPrevoteValue` with `v ∈ Question` (`Unask:110`); the earlier lock may be Mu; the Core argument does not depend on the lock's value | Valid |
| U7 | a later Mu prevote requires `MuVotable(r)` | the guard (`Unask:70`, `86`); as a historical invariant it is `Inv_MuNeedsCertificates` (`Unask:127-129`). Using it in a later state needs `MuVotable` to be monotone; X does not say so. It is: Nil precommit records are never removed and `Byzantine` is constant | Valid; **Gap G4** |
| U8 | L3 redone: ordinary least conflicting `PV` by I3Q; Mu by its guard and F1; same round by L2 | Correct with U7 (`proof-p10.md` Theorem M3) | Valid |
| U9 | Mu precommitted then replaced by a question value is not a fork | archive probe `unaskprobe_1x4_muthenq.cfg` shows it is reachable (`formal/tlc/README.md`) | Valid |
| U10 | not covered: `either` with one safe axis, `none`, weak certification, unsafe unlock, local-cap | archive counterexamples exist for each (`formal/tlc/README.md`, rows `unask_4x1_r2_either*`, `unask_4x4_r2_either_agreement`, `unask_4x1_none*`, `unask_4x4_none_agreement`, `unaskweak_1x1_r4_either`, `p2_1x1_unsafe`, `localcap_1x1_K1`, `localcap_1x1_K5`, `localcap_4x1_K1_guard`; their logs are not in the repository). New logs for three of them are in `p10/` (see `proof-p10.md` §8) | Valid |

### 2.6 The finite-prefix argument and the round bound

X's argument has nothing that depends on `Rounds` being finite: the least element exists in
any nonempty set of naturals, quorum counts are inside the finite axes, and the `Resume`
maximum is over a set bounded by `rMaxSigned[n]`. So the direct route works. The prefix route
needs care at every guard that reads `Rounds`, a round bound or a record at an arbitrary
round. There is no `MaxRound` constant in the Core or Unask: the only bound is membership in
`Rounds`. The guards, with the audit in `proof-p08.md` §3:

- membership tests of a parameter: `vr ∈ Rounds` (`Core:98`), `rNext ∈ Rounds` (`Core:185`),
  `r ∈ Rounds` (`Core:192`, `228`, `236`), `rResume ∈ Rounds` (`Core:218`), and the
  quantifier ranges of `Next`, `UNext`, `UCNext` (`Core:256-265`, `Unask:110-117`,
  `UnaskCrash:17-18`);
- definitions over all of `Rounds`: `pvProofHist` (`Core:110`, `Unask:103`), `FullByz`
  (`Core:243`), `UInit`'s ballot (`Unask:105-106`);
- the guard `byzPrevotes # FullByz("prevote")` (`Core:249`): an inequality against a set
  over all of `Rounds`, neither monotone nor local to a round;
- `MuVotable(r)` (`Unask:60-62`): a universal quantifier over `Rounds`, restricted to
  `r0 < r`.

The last two are the only guards that could be enabled in the bounded instance because of
the bound. Both are shown harmless in `proof-p08.md` §3. The boundary effects of the bounded
instance (no `AdvanceRound` from the top round, no `Resume` once a validator has signed in the
top round, no Byzantine vote above the top round) only remove behaviours, and the prefix
correspondence never needs a step above its bound.

## 3. Map between X and P

| X | P | Same argument? | Notes |
|---|---|---|---|
| I1 (single slot) | C3, with L2 (own record lemma) | Yes | |
| I1 (round order), "round discipline justification" | C8, with F1 and F2 of P §3 | Yes, X informal | X has no state form (G1) |
| I2 | C4 (= C6(b)), C6(a), C7, and C1's lock equivalences | Yes | X has no typing conjunct (G1) |
| I3 | C5 | Identical formula (`Core:317-323`) | |
| I4 | C9, with P's L1 (monotonicity) and L4 (frame) | Yes | |
| — | C1 (`TypeOK`) | X lacks it | needed for L9-type steps (G1) |
| — | C2 (`Inv_ProofHist`) | X lacks it | not needed for safety; P uses it only for C2′ |
| per-action bullets | Theorem 2, cases A1 to A11 | Same case split; P is conjunct by conjunct, X is a sketch | X's prevote case = P's A1 × C5 (D1, D2, D3) |
| (implicit) | L2 (own record), L3 (Resume maximum), L4 (frame), L5 (locality and positivity) | P only | X uses each implicitly |
| L1 (honest intersection) | L6, L7, L8 | Yes | name clash: P's L1 is certificate monotonicity |
| L2 (same round; `PC ⇒ PV`) | Theorem 3(b), the `ρ1 = ρ0` case of 3(c), L9; `NoConflict` at equal rounds | Yes | |
| L3 (least conflicting `PV`) | Theorem 3(c) | Yes | X takes the least round over all conflicting values, P per fixed `w`; equivalent |
| main theorem | Theorem 3(d), Theorem 4 | Yes | |
| finite-prefix step | H1 discussion (`proof.md:47-52`) | Neither writes it out | `proof-p08.md` |
| — | Theorem 1 (`Init ⇒ J`) | X: base-case paragraph | |
| — | Lemma E (erasure, for the TLC runs) | P only | not part of the safety proof |
| — | §9 cutoff (Argued) | P only | not used |
| F1 | none in P; `rule-of-five-and-unasking.md` Lemmas 8.1, 8.2; `Inv_FailedRoundHasNoQC` (`Unask:122-124`) | — | X covers what P does not |
| I3Q | none in P | — | C5 restricted to question values (`proof-p10.md`) |
| Mu barrier (L3 redone) | none in P | — | `proof-p10.md` Theorem M3 |
| Unask and UnaskCrash actions | none in P | — | P covers the Core only |

What X covers that P does not: the withdrawal extension (F1, I3Q, the Mu case of the
barrier, crash with Mu locks), and the explicit observation that the exact intersection
condition is `|B ∩ A*| < 2q − n`. What P covers that X does not: a typed, state-level
invariant with a written case for every (action, conjunct) pair; the own-record, maximum,
frame and locality lemmas; `Init ⇒ J` in full; Lemma E; a recorded independent review; and the
bounded TLC evidence for each lemma.
