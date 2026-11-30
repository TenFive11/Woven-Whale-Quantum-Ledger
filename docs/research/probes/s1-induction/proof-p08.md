# S1-P08: agreement for unbounded rounds

Date 2026-11-30. Spec: `formal/formal_p2_corrected/WovenP2_Core.tla` (sha256 59b47c27…4a35),
`WovenP2_Unask.tla` (dc4c2003…b5a), `WovenP2_UnaskCrash.tla` (0dd4d03b…a9e5), all unchanged.
Builds on the repository proof `proof.md` (P) and does not change it.

**Label: Argued (written).** Not independently reviewed, not mechanically checked (no proof
checker runs here). It is not a project claim of unbounded cross-round safety: the owner's
directive stands until the owner promotes it.

The owner's ruling asks P08 to quantify over arbitrary `R`, either by a finite-prefix
correspondence or by a direct proof over `Nat`, accounting for every guard affected by the
round boundary. Both routes are written here. Route D (direct) is shorter; Route F (prefix)
uses P's Theorem 4 unchanged, as stated, with its H1.

## 1. H1 exactly as P states it

`proof.md:36-39`:

> **H1.** `Rounds` is a finite set of natural numbers. Theorem 1 also needs `0 ∈ Rounds`.
> The core does not assume H1; every config in the repository satisfies it. Consequences
> used below: `-1 ∉ Rounds`, `-2 ∉ Rounds`, every round is `≥ 0`, and every nonempty subset
> of `Rounds` has a least and a greatest element.

As a formula (`S1_H1` in `formal/formal_p2_corrected/WovenP2_S1Mu.tla`):
`IsFiniteSet(Rounds) ∧ Rounds ⊆ Nat ∧ 0 ∈ Rounds`.

H1 excludes `Rounds = Nat`. So P's Theorem 4 ("for every finite `Rounds ⊆ Nat`",
`proof.md:548-550`) is a statement about each bounded instance, not about the unbounded one.

Define **H1′** == `Rounds ⊆ Nat ∧ 0 ∈ Rounds` (`S1_H1prime` in the same module). `Rounds = Nat`
satisfies it. H1′ is weaker than `S1_H1` (which folds in `0 ∈ Rounds`), but not than bare H1:
P's H1 proper is `IsFiniteSet(Rounds) ∧ Rounds ⊆ Nat`, with `0 ∈ Rounds` an extra hypothesis of
Theorems 1 and 4 only.

## 2. Route D: P's proof over `Rounds ⊆ Nat` without finiteness

**Theorem 4′.** *Under H0, H1′ and H2, `Spec ⇒ □J`; with `DisjunctiveFaultBound` also
`Spec ⇒ □(NoConflict ∧ Inv_QuorumBarrier ∧ Inv_Agreement)`. In particular for `Rounds = Nat`.*

Proof: P's proof, verbatim, with H1 replaced by H1′ at each use. The independent review lists
the uses of H1 (`s1-proof-review.md` §5); I re-derived the list by reading every step of
`proof.md` §§2 to 7:

| Use | Where in P | What it needs | Under H1′ |
|---|---|---|---|
| U1 | A1 × C5, case D1: `ρ0 ≤ -1` is impossible | every round `≥ 0` | `Rounds ⊆ Nat` |
| U2 | C1′ in A3, A7, A8 and Theorem 1: `-1 ∉ Rounds`, `-2 ∉ Rounds` | `Rounds ⊆ Nat` | same |
| U3 | L3: `X = {p.r : p ∈ P}` has a greatest element | X finite and nonempty | see below |
| U4 | Theorem 3(c): `R = {ρ ∈ Rounds : ρ ≥ ρ0 ∧ QC(ρ, w)}` has a least element | well-ordering | every nonempty subset of `Nat` has a least element |
| U5 | Theorem 3(d): two rounds can be ordered | a total order | `≤` on `Nat` |
| U6 | Theorem 1: `curRound = 0 ∈ Rounds` (C1) | `0 ∈ Rounds` | same |

U3 under H1′. L3 is applied only in A8, to a state `s` with `J(s)`. By C8(c) every own
precommit of `n` has round `≤ rMaxSigned[n]`, and by C1 `rMaxSigned[n] ∈ {-1} ∪ Rounds`. So
`X ⊆ 0 .. rMaxSigned[n]`, a finite interval; a nonempty subset of a finite set of naturals has
a greatest element. So L3 holds with the hypothesis "C1, C3 and C8(c)" instead of "C1, C3 and
H1". This is the review's finding M2 and P's own note (`proof.md:47-52`); the scout's remark
that a slice smaller than J cannot use it (it needs C8) applies to mechanization only, not here,
because J contains C8.

No other step of P mentions `Rounds` in a way that depends on finiteness:

- L1 and L7 count signers inside `Warp` and `Weft`, finite by H0. `Rounds` does not occur.
- L2, L4, L5, L9 and Lemma E are about records and frames; they hold for any `Rounds`.
- `FullByz` and `[Rounds → {-1} ∪ Rounds]` are sets for any `Rounds`; C1 and C2(a) only type
  them. A9 to A11 use that `FullByz` is the type set of C1, which holds for any `Rounds`.
- `OwnPrevote`, `OwnPrecommit` and `Resume` use `CHOOSE` over sets that are well defined for
  any `Rounds`.

So every step goes through. **Status: Argued (written).** ∎

The same holds for the withdrawal modules (`proof-p10.md` §6): no step there uses finiteness
of `Rounds`; `MuVotable` quantifies over `{r0 ∈ Rounds : r0 < r}`, which is finite anyway.

## 3. Route F: the finite-prefix correspondence

This route uses P's Theorem 4 as stated (with H1) at each bound, and makes X's "same proof on
finite prefixes with no predetermined R" precise.

### 3.1 Instances and projection

Fix the constants other than `Rounds` (H0, H2). Let `Rounds∞` satisfy H1′ (for example
`Nat`), and for `K ∈ Nat` let `Rounds_K = Rounds∞ ∩ 0..K`. Each `Rounds_K` satisfies H1.
Write `Spec∞` and `Spec_K` for `Spec` (or `USpec`, `UCSpec`) with `Rounds` set to `Rounds∞`
and `Rounds_K`.

For a state `s` of `Spec∞`, `π_K(s)` is the state with:

- `curRound`, `step`, `lockedVal`, `lockedRound`, `rMaxSigned`, `decided` unchanged;
- `prevotes`, `precommits`, `byzPrevotes`, `byzPrecommits` restricted to records with
  `r ≤ K`;
- `pvProofHist[n]` restricted to the domain `Rounds_K`, for each honest `n`.

### 3.2 The bound of a prefix

Let `σ = s0 →a1 s1 → … →ak sk` be a finite prefix of a behaviour of `Spec∞`, where `ai` is the
action instance taken (with its parameters), or a stutter. Let `K(σ)` be the greatest of `0`
and every round parameter in `a1 … ak`: `vr` when `vr ≠ -1`, `rNext`, the round of
`HonestDecide`, `rResume`, and the round of a single Byzantine record. The Mu actions,
`HonestPrevoteNil`, `HonestPrecommitAndLock`, `HonestPrecommitNil`, `CrashToQuarantine` and
`ByzantineDump` have no round parameter.

**Lemma B.** *For every `i ≤ k` and honest `n`: `curRound[n]`, `rMaxSigned[n]` and
`lockedRound[n]` are `≤ K(σ)` in `s_i`; every honest record of `s_i` has round `≤ K(σ)`;
`pvProofHist[n][ρ] = -1` for every `ρ > K(σ)`; and every value `pvProofHist[n][ρ]` is in
`{-1} ∪ 0..K(σ)`.*

Proof, by induction on `i`. `Init`/`UInit`: rounds `0` and `-1`, no records, every proof
entry `-1`. Step: `curRound[n]` changes only in `HonestAdvanceRound` (to `rNext`) and `Resume`
(to `rResume`), both `≤ K(σ)`. Every honest record is created at `curRound[n]`
(`Core:129`, `141`, `164`, `177`; `Unask:71`, `87`). `rMaxSigned[n]` is set to a value
`≤ curRound[n]` (`Core:131`, `142`, `167`, `178`; `Unask:73`, `90`). `lockedRound[n]` is set
to `curRound[n]` (`Core:166`, `Unask:89`), to `-2` (`Core:204`), or to the round of an own
record or `-1` (`Core:210-212`, `221`). `pvProofHist[n][r]` is written only at
`r = curRound[n]` (`Core:130`, `Unask:72`), and the value written is the `vr` parameter of
that `HonestPrevoteValue` step (`Core:130`), which is `-1` or `≤ K(σ)` by the definition of
`K(σ)`; `HonestPrevoteMu` writes `-1` (`Unask:72`). This last clause is what G1 and G2 need when
`HonestPrecommitAndLock` passes `pvProofHist[n][r]` as `vr` to `PriorRoundUnlockProofValid`
(`Core:162` → `Core:98-100`). ∎

### 3.3 Guard audit

There is no `MaxRound` constant in any of the three modules; the only round boundary is
membership in `Rounds`. The table lists every place in the action definitions and the initial
predicates that mentions `Rounds`, or reads a record at a round other than `curRound[n]`.
"Agree" means: for `K ≥ K(σ)` and every `s_i` of `σ`, the expression has the same value in
`s_i` under `Rounds∞` and in `π_K(s_i)` under `Rounds_K`.

| # | Expression (file:line) | Why it agrees |
|---|---|---|
| G1 | `vr ∈ Rounds` in `PriorRoundUnlockProofValid` (`Core:98`) | `vr ≤ K`, so `vr ∈ Rounds∞ ⟺ vr ∈ Rounds_K` |
| G2 | `lockedRound[n] ≤ vr < r`, `HasPrevoteQC(vr, v)` (`Core:99-100`) | scalars unchanged; the certificate reads records at round `vr ≤ K`, which `π_K` keeps |
| G3 | `OwnPrevote(n, r)`, `OwnPrecommit(n, r)` at `r = curRound[n]` (`Core:124`, `140`, `150`, `156`, `176`; `Unask:69`, `82`, `83`) | `r ≤ K` (Lemma B); records at `r` are kept |
| G4 | `HasPrevoteQC(r, v)` at `r = curRound[n]` (`Core:157`; `Unask:84`); `pvProofHist[n][r]` (`Core:162`) | `r ≤ K`; the restricted function agrees at `r` |
| G5 | `rNext ∈ Rounds` (`Core:185`) | `rNext ≤ K` |
| G6 | `r ∈ Rounds`, `HasPrecommitQC(r, v)` in `HonestDecide` (`Core:192-193`) | `r ≤ K` |
| G7 | `Resume`: `ownPCs`, its maximum and value (`Core:208-213`); `rResume ∈ Rounds`, `rResume > rMaxSigned[n]` (`Core:218-219`) | `ownPCs` contains only honest records, all `≤ K` (Lemma B), so it is the same set; `rResume ≤ K` |
| G8 | `r ∈ Rounds`, record `∉ byzPrevotes` / `byzPrecommits` (`Core:228-229`, `236-237`) | `r ≤ K`; records at `r` are kept |
| G9 | `ByzantineDump`: guard `byzPrevotes # FullByz("prevote")` and effect `FullByz` (`Core:243`, `249-251`) | The one guard that compares against a set over all of `Rounds`. With `DUMP_BYZ = TRUE` the single-record Byzantine actions are disabled (`Core:227`, `235`), so `byzPrevotes` changes only by the dump, from `{}` (`Core:112`) to `FullByz∞`, after which the guard is false. So the dump fires at most once, from `{}`. Before it, the guard is `{} ≠ FullByz∞`, true iff `Byzantine ≠ {}` (`Values ≠ {}` by H0, `0 ∈ Rounds`); in `π_K` it is `{} ≠ FullByz_K`, true iff `Byzantine ≠ {}`. Same truth value. Effect: `π_K(FullByz∞) = FullByz_K` for both kinds. With `DUMP_BYZ = FALSE` the dump is disabled in both |
| G10 | `MuVotable(r)`: `r ≥ MU_MIN_ROUND ∧ ∀ r0 ∈ Rounds : r0 < r ⇒ RoundCertifiedFailed(r0)` (`Unask:60-62`) | The one universal quantifier over `Rounds` in a guard. `r = curRound[n] ≤ K`, so `{r0 ∈ Rounds∞ : r0 < r} = {r0 ∈ Rounds_K : r0 < r}`. `RoundCertifiedFailed(r0)` (`Unask:55-58`) reads `NilPrecommitters(r0)` (honest records at `r0 < K`, kept) and the constants `Byzantine`, `Warp`, `Weft`, `CERT_MODE`. `MU_MIN_ROUND` is a constant |
| G11 | `pvProofHist` initial value (`Core:110`, `Unask:103`) | `π_K` of `[ρ ∈ Rounds∞ ↦ -1]` is `[ρ ∈ Rounds_K ↦ -1]` |
| G12 | `UInit` ballot `FullByz` (`Unask:105-106`) | `π_K(FullByz∞) = FullByz_K` |
| G13 | quantifier ranges of `Next` (`Core:256-265`), `UNext` (`Unask:110-117`), `UCNext` (`UnaskCrash:17-18`) | every round parameter of `σ` is `≤ K`, so it is in `{-1} ∪ Rounds_K` or `Rounds_K` |

G1 and G2 also cover the call from `HonestPrecommitAndLock`, where `vr = pvProofHist[n][r]`
(`Core:162`): by Lemma B its value is `-1` or `≤ K`.

**ASSUMEs.** Both instances satisfy the modules' `ASSUME`s: `CoreAssumptions` (`Core:31-42`)
and `UnaskAssumptions` (`Unask:40-43`) do not mention `Rounds`, and every other constant is
the same in `Spec∞` and `Spec_K`. So `Spec_K` is a legitimate instance for P's Theorem 4
(and `proof-p10.md` Theorem M4).

Everything else in the guards reads `curRound[n]`, `step[n]`, `lockedVal[n]`, `lockedRound[n]`,
`rMaxSigned[n]`, `decided[n]` or constants, which `π_K` leaves unchanged.

**Boundary effects of `Spec_K`.** In `Spec_K` a validator at the top round of `Rounds_K`
cannot advance (G5), a crashed validator that signed at the top round can never resume (G7),
and no Byzantine record exists above the top round (G8, G9). Each of these only removes
behaviours of `Spec_K`. The correspondence below never asks `Spec_K` for a step with a round
above `K`, so none of them matters. Conversely, the only guards that could be enabled in
`Spec_K` because of the bound are those that read all of `Rounds` negatively or universally:
G9 and G10. Both agree, as shown.

**Effects.** Every action adds at most one honest record at `curRound[n] ≤ K`, or updates a
scalar of `n`, or writes `pvProofHist[n][curRound[n]]`, or (the dump) sets the Byzantine sets
to `FullByz`. `π_K` commutes with each: restriction to `r ≤ K` commutes with adding a record
at a round `≤ K`, with `EXCEPT ![n][r]` for `r ≤ K`, and maps `FullByz∞` to `FullByz_K`.

### 3.4 The correspondence and the theorem

**Lemma F.** *For every finite prefix `σ` of a behaviour of `Spec∞` and every `K ≥ K(σ)`,
`π_K(s0) → … → π_K(sk)` is a finite prefix of a behaviour of `Spec_K`, each step by the same
action instance (or a stutter).*

Proof. `π_K(s0)` satisfies `Init_K` (G11, and the other variables are equal; for Unask, G12).
For each step, the instance's parameters are in the ranges of `Next_K` (G13), its guard has the
same value in `π_K(s_{i-1})` (G1 to G10), and its effect commutes with `π_K` (§3.3). A
stuttering step projects to a stuttering step. ∎

**Theorem F.** *Under H0, H1′ for `Rounds∞`, H2 and `DisjunctiveFaultBound`, every reachable
state of `Spec∞` satisfies `Inv_Agreement`, `Inv_QuorumBarrier` and `NoConflict`.*

Proof. Let `sk` be reachable, the last state of a finite prefix `σ`.

- `Inv_Agreement` reads only `decided`, which `π_K` does not change. By Lemma F with
  `K = K(σ)`, `π_K(sk)` is reachable in `Spec_K`. `Rounds_K` satisfies H1, so P's Theorem 4
  gives `Inv_Agreement` at `π_K(sk)`, hence at `sk`. `DisjunctiveFaultBound` is a formula over
  `Warp`, `Weft`, `Byzantine` only, identical in both instances.
- **Round-locality.** An instance of `Inv_QuorumBarrier` or `NoConflict` names at most two
  rounds `ρ0, ρ` and reads only certificates at those rounds. Take `K ≥ max(K(σ), ρ0, ρ)`:
  the certificates at `ρ0` and `ρ` are the same in `sk` and `π_K(sk)`, and `π_K(sk)` is
  reachable in `Spec_K` (Lemma F), where P's Theorem 4 gives the instance. So every instance
  holds at `sk`.

Every state of a behaviour is the last state of a finite prefix, so `Spec∞ ⇒ □(…)`. ∎

For the withdrawal modules, the same proof with `proof-p10.md` Theorem M4 in place of P's
Theorem 4, under the regime conditions stated there (G10 and G12 are the Unask rows).

**Status: Argued (written).** It depends on P's Theorem 4 (Argued (written), independently reviewed; promotion to "reviewed proof within assumptions" awaits the owner) and on the guard audit above.

## 4. Correction to X's prefix statement

X says every finite prefix has finitely many recorded votes. With `Rounds∞ = Nat` this is
false for the Byzantine records after a dump (G9) and from the first state of `USpec` and
`UCSpec` (G12). Only the honest records are finite (Lemma B), and only that is used. Route F
handles the infinite Byzantine sets through `π_K`; Route D never needs finiteness.

## 5. H1 and the conclusion: non-circularity

The owner allows H1 as an `ASSUME` in a sibling proof module only after a reviewer shows that
it does not assume the conclusion. The argument for that reviewer to check:

1. **Signature.** H1 is a constant formula in one constant, `Rounds`. It mentions no state
   variable, no action, no other constant (`Warp`, `Weft`, `Byzantine`, `Values`,
   `UNSAFE_UNLOCK`), no certificate and no decision. The conclusion,
   `Spec ⇒ □(Inv_QuorumBarrier ∧ Inv_Agreement)`, is a temporal formula about `decided` and
   the record sets. A constant formula can entail it only by making the hypotheses
   inconsistent, or by fixing the other constants so that the conclusion becomes trivial.
   H1 does neither (points 2 and 3).
2. **Consistency.** H0, H1, H2 and `DisjunctiveFaultBound` have a common model: the constants
   of `p10/p10_uc_1x1_r3_both.cfg` (`Rounds = {0, 1, 2}`, 1 + 1, no Byzantine). TLC evaluated
   `S1_H1`, `S1_H1prime` and `S1_H2` as invariants there and found them true (log in `p10/`).
   This matters for an `ASSUME` in a proof checker: an inconsistent assumption would prove
   every theorem, which is the real circularity hazard.
3. **Independence.** H0 ∧ H1 does not entail the conclusion: there are models of H0 ∧ H1 in
   which `Inv_Agreement` fails.
   - H2 dropped, fault bound kept: `p2_1x1_unsafe.cfg` (`Rounds = {0, 1}`, `Byzantine = {}`,
     `UNSAFE_UNLOCK = TRUE`): `Inv_Agreement` violated (`formal/tlc/README.md`, Zip spec
     table). The same in the withdrawal model: `p10/p10_neg_unsafe_agreement.cfg`, violated
     (log in `p10/`).
   - Fault bound dropped, H2 kept: `p2_4x4_2byz_dump.cfg` (`Rounds = {0}`, two Byzantine per
     axis): `Inv` violated (same table).

   So the conclusion needs H2 and the fault bound in addition to H1. H1 carries none of the
   conclusion's content.
4. **Use audit.** The six uses U1 to U6 (§2) are: sentinels are not rounds, rounds are
   nonnegative, a maximum and a least element exist, two rounds can be compared, and the
   initial round is a round. None is a statement about votes, locks, certificates or
   decisions. None cites `Inv_Agreement`, `Inv_QuorumBarrier`, `NoConflict` or any conjunct
   of J.
5. **The converse is false too.** The conclusion does not entail H1: by Route D it holds for
   `Rounds = Nat`, where H1 is false. So H1 is not a restatement of the conclusion.

The same five points hold for H1′. H1′ is weaker than `S1_H1` (H1 with `0 ∈ Rounds`, the form
P's Theorem 4 uses; `WovenP2_S1Mu.tla:30`), not than bare H1 (`proof.md:36`): `Rounds = {1, 2}`
satisfies bare H1 and not H1′. For P's Theorems 2 and 3 alone, `Rounds ⊆ Nat` suffices.
**Recommendation (Argued):** if an
`ASSUME` is wanted, use H1′. It covers `Rounds = Nat` directly (Route D) and every repository
config. With H1 itself, the unbounded statement needs Route F as a separate meta-level argument.

This section is my argument, not the independent review the owner requires; I wrote both it
and Route D.
