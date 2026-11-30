# Woven-Whale-Quantum-Ledger: the mathematics, current state (2026-11-30)

This document gathers in one place every formula, rule and theorem that the protocol and its
tests rely on. For each one it states how far it is established, and it ends with the open
items, each with an acceptance criterion.

The code it describes is `verification/run_p5_multiheight_testnet.py` (P5, through change 37), the Rust kernel `kernel/` (milestone 1, §5.12) and the Rust witness `kernel/woven-witness` (milestone 2, §5.13)
and the canonical TLA+ spec `formal/formal_p2_corrected/WovenP2_Core.tla`. Longer derivations
stay where they were written: `rule-of-five-and-unasking.md` (RoF),
`p5-timeouts-availability-registration.md` (TAR) and `formal/tlc/README.md` (TLC). Section
numbers below refer to this document unless a file is named.

**Status labels.**

| Label | Meaning |
|---|---|
| **Proved** | A complete argument is written here or in the cited file. |
| **Model-checked (complete)** | TLC explored every reachable state for the stated constants. |
| **Model-checked (bounded)** | TLC found no violation but did not finish, so it is not a proof. |
| **Measured** | A test, probe or experiment in the repository reproduces it. |
| **Argued** | A written argument, tested but neither proved in full nor model-checked. |
| **Open** | Not established. |

---

## 1. System model and notation

**Validators.** Two disjoint axes, Warp `W` and Weft `E`, with `n_W` and `n_E` validators
each. The testnet runs `n_W = n_E = 4`.

**Per-axis fault bound and quorum.** For an axis `A`:
`f_A = ⌊(n_A − 1)/3⌋` and `Q_A = n_A − f_A`.
For `n = 4` this gives `f = 1` and `Q = 3`.

**Faults.**
- A Byzantine validator may sign anything.
- A crashed validator is silent.
- Safety is claimed for at most `f_A` Byzantine validators on at least one axis (see §2).
- Liveness is claimed only for at most `f_A` faulty validators on every axis, after the
  network stabilises (partial synchrony).

**Heights and rounds.** Consensus runs height by height. Each height has rounds
`r = 0, 1, …`, and each round has three steps: propose, prevote, precommit. The proposer of
`(h, r)` is `v[(h + r) mod (n_W + n_E)]` with `v = warp ++ weft`.

**Certificates.**
- A prevote (or precommit) certificate for value `x` in round `r` is a set of signed votes
  for `x` holding at least `Q_W` Warp and at least `Q_E` Weft signers.
- A commit is a precommit certificate for a value other than Nil.

**Witness fence.** Four witnesses `w_1 … w_4`, threshold `t = 3`. Every signing operation of a
validator key needs receipts from `t` witnesses, given in exchange for a watermark (§5).

---

## 2. Quorum arithmetic

**2.1 Intersection (Proved, RoF §4).** Two quorums on one axis share at least `2Q − n`
validators. With `Q = n − f`:
- `2Q − n = n − 2f ≥ f + 1` whenever `n ≥ 3f + 1`;
- so two quorums share an honest validator while at most `f` validators of the axis are
  Byzantine.

At `n = 4` the overlap is 2. Conflicting quorums need `2Q − n = 2` double-signers on that axis.

**2.2 Product rule (Proved for one round).**
- **Safety is disjunctive.** Conflicting certificates in one round need conflicting quorums on
  BOTH axes, hence `≥ 2Q_A − n_A` Byzantine validators on Warp AND on Weft. So one axis within
  its bound is enough.
- **Liveness is conjunctive.** Each axis needs `Q_A` live honest validators.

**2.3 Placement counts at 4 + 4 (Measured, exact enumeration, `availability_correlated.py`).**

| Faulty validators | Product rule | Flat 6-of-8 |
|---|---|---|
| 2 crashed: live in | 16 of 28 placements | 28 of 28 |
| 3 Byzantine: unsafe in | 0 of 56 | 0 of 56 |
| 4 Byzantine: unsafe in | 36 of 70 (`C(4,2)²`) | 70 of 70 |

**2.4 Across rounds (Model-checked at small constants; unbounded rounds not claimed).**
- **S1 written proof (2026-11-30; not a project claim).** A written proof of obligation (2), and of `Spec ⇒ □Safety` for every finite set of rounds under H1 and H2, exists (`docs/research/probes/s1-induction/proof.md`), with one independent review (2026-11-30) and no machine check. Per the owner's directive the project does not claim unbounded cross-round safety until the owner accepts this proof or it is machine-checked (TLAPS, which needs H1 as an `ASSUME`).
  H1: `Rounds` is a finite set of naturals containing 0 (not an `ASSUME` of the core). H2:
  `UNSAFE_UNLOCK = FALSE`. The proof's own label (`Proved (written, not machine-checked; one
  independent review, 2026-11-30)`) is kept in `proof.md` and the S1 README only. Its round
  cutoff (13 rounds, 7 values) is **Argued**; one within TLC's reach is **Open**. Accepting the
  proof as a project claim is an owner decision.
- Bounded TLC evidence for the same J: S1 README sections 5 and 12. This includes a check
  with two honest validators and every Byzantine prevote subset at MaxRound 1, read
  through the erasure lemma written in `proof.md` (Lemma E, under the same review, no machine
  check), with the generator's exactness Argued. The S1 (2026-11-29) bullets below remain the
  project's status for unbounded rounds (Argued, not machine-checked).
- Regime 1 (`{w1} / {e1}`) and Regime 2 (`{w1, w2} / {e1}`) are safe. The checks are complete
  for `MaxRound ≤ 1` and bounded for `MaxRound = 2`.
- Regime 3 (`{w1, w2} / {e1, e2}`) forks, with an 11-step trace (TLC README).
- The lock rule carries the one-round argument across rounds only as far as these runs reach.
- **Inductive invariant (S1, 2026-11-29; `probes/s1-induction/README.md`).** Candidate
  `J = CoreInductiveInv ∧ Inv_ProofHist` (`WovenP2_Inductive.tla`). In words: every honest value
  precommit and lock is justified by a prevote QC in its round; a lock is the validator's highest
  own value precommit; a prevote for `w` after an own precommit for `v ≠ w` in `r0` needs a prevote
  QC for `w` in `[r0, r)`; signing discipline. Two TLC CTIs led there: J0 had no lock
  conjuncts and J1 had no round discipline.
  - **What "complete" means here.** For these inductiveness runs it means TLC enumerated every
    `TypeOK ∧ J` state of the stated constants and checked all of their successors. It does not
    mean every reachable state. The constants are exactly those listed; no result is extended to
    more rounds or values.
  - **(2) J inductive, local model** (one validator, certificates as free variables).
    - **J3 Model-checked (complete)** at Rounds = {0, 1} with 2 values.
    - At Rounds = {0, 1, 2} (MaxRound 2), with 2 and 3 values, what is **Model-checked
      (complete)** is **J2 in the decision-erased local model**. From there to J3, the
      decision part is **Argued**.
    - J3 at 2 rounds × 3 values has **no result**. MaxRound 3 has **no result** (60-minute cap).
    - The step from one validator to every roster and Byzantine set is a decomposition that is
      **Argued**, not checked.
  - **(2) J inductive, globally, literal.** Literal means the Byzantine sets range over every
    subset, or there is no Byzantine validator. **Model-checked (complete)** for:
    - 1 + 1 with no Byzantine validator, MaxRound 1;
    - 1 + 1 `{e1}`, MaxRound 1;
    - 2 + 1 `{e1}`, MaxRound 0 only;
    - 1 + 1 `{e1}`, MaxRound 2 (13,194,720 states).

    The 1 + 1 rosters have one honest validator: the local model's roster, with real
    certificates. So they do not exercise the step from one validator to many. No literal
    global run with two honest validators reaches two rounds:
    2 + 1 `{e1}` at MaxRound 1 has **no result** (time cap). The first commit's global runs
    with all Byzantine records present are not checks of (2): a planted precommit bug passes
    them and fails the every-subset runs (review, 2026-11-29).
  - **(1) Init ⇒ J.** Immediate by inspection; also **Model-checked (complete)** at 4 × 4,
    Regimes 1 to 3.
  - **(3) J ⇒ NoConflict. Model-checked (complete) under the all-Byzantine reduction**, which is
    sound for (3) by monotonicity and is **Argued**.
    - At the message level for 4 + 1 and 1 + 4 at MaxRound ≤ 1.
    - At 4 × 4 for one round only.
  - **Controls.**
    - `UNSAFE_UNLOCK` gives a CTI, in the two-round model and in the decision-erased model.
    - The planted bug fails the every-subset runs and the local model.
    - With both axes over the bound, (3) fails, `NoConflict` included. That J stays inductive
      there rests on the local model only.
  - **Unbounded rounds and any roster: Argued** (a written case split for (2) and a
    minimal-round argument for (3), neither machine-checked). This is not Proved: no TLAPS check, and no round cutoff (Open).

**2.5 Weak certificate for a round skip (Proved).** A set of signers holding more than `f_A`
validators of some axis contains an honest validator. Change 1 uses it: a node jumps to the
highest round `r' > r` with such a set of votes.

---

## 3. Rounds, locks and timeouts

**3.1 Lock rule (Model-checked).** These are the canonical spec's rules:
- A validator precommits `x` in round `r` only with a prevote certificate for `x` in `r`, and
  locks `(x, r)`.
- A locked validator prevotes another value `y` only with a prevote certificate for `y` from a
  round at or after its lock (unlock proof).
- At most one vote per (round, kind): `Inv_SingleSlotUniqueness`. It is enforced in the
  durable signer (P5 changes 20, 21) and checked by TLC.

**3.2 Timeout backoff (Proved, RoF §4).**
- The step timeout in round `r` is `T(r) = base · (1 + r/2)`.
- A failed round costs one or two step timeouts.
- Rounds `0..R` together cost between half of and all of
  `Σ_{r=0}^{R} 2 base (1 + r/2) = base (R + 1)(R + 4)/2`.

**3.3 Proposer runs (Measured, exhaustive).** With at most `f` faulty validators per axis,
the longest run of consecutive faulty proposers is `f_W + f_E`: 2 at 4 × 4.

**3.4 Adaptive base timeout, change 29 (the inequality is Proved; the option is implemented and OFF by default).**
- **Estimator.** For each channel `c` (proposal, third Warp prevote, third Weft prevote) the
  node keeps an exponentially weighted mean and variance (alpha = 1/8):

  ```
  d = x − μ ;  μ ← μ + αd ;  σ² ← (1 − α)(σ² + α d²)
  ```

- **Base.** `base = min(ceiling, max_c (μ_c + k σ_c))`, with `k = √((1 − ε')/ε')` and
  `ε' = ε/3`. At `ε = 0.05`, `k = √59 = 7.68`. Until every channel has `warmup = 4`
  samples, the base stays at the configured `timeout_s`.
- **Bound.** Cantelli: `P(X − μ ≥ kσ) ≤ 1/(1 + k²) = ε'`. The union bound over 3 channels
  gives a total of at most `ε`, for delays whose true moments are `(μ, σ)`. The estimates come
  from correlated samples, so this is a target, not a guarantee.
- **Floor.** The signer floors the base: `set_timeout_base(b) = max(floor, b)`. It is an API
  boundary, not a process boundary.
- **Safety.** Timeouts decide liveness only. No rule that decides what gets signed reads the
  base, except `_verify_timeout`.
- **Measured (A/B, 60 runs).** No latency difference was significant (exact Mann–Whitney,
  smallest p = 0.3095), with 0 conflicting commits. The option is OFF by default (TAR §1).

**3.5 The exact Mann–Whitney test used (Proved).** Over all `C(n_a + n_b, n_a)` splits of the
pooled runs:

```
U = Σ_{a,b} [a > b] + ½ [a = b]
p = #{splits with |U − n_a n_b/2| ≥ |U_obs − n_a n_b/2|} / C(n_a + n_b, n_a)
```

At 5 + 5 runs the smallest possible p is `2/252 = 0.0079`. It is tested in
`test_p5_adaptive_timeout.py`.

---

## 4. Withdrawal ("unasking") as a decided value

**4.1 Rule (RoF §8).** An honest validator may prevote Mu (the withdrawal) in round
`r ≥ MU_MIN_ROUND` only if every round below `r` is certified failed by Nil precommits. The
certificate is a Nil quorum on `either` axis or on `both` axes. Mu is then decided like any
value.

**4.2 Lemma 1 (Proved).** If axis `A` has at most `f_A` Byzantine validators and `Q_A`
validators of `A` signed Nil precommits in round `r`, no value has a precommit certificate in
`r`. At most `n_A − (Q_A − f_A) = 2f_A` validators of `A` precommitted a value, and
`2f_A < Q_A`.

**4.3 Lemma 2 (Proved).** With Nil quorums on both axes and at least one axis within its
bound, Lemma 1 applies to that axis.

**4.4 Model-checked results (TLC 1.7.4, full tables in RoF §8 and the TLC README).**

| Setting | `either` certificate | `both` certificate |
|---|---|---|
| 4 Warp + 1 Weft, both axes within bound, two rounds | Safe, complete | Safe, complete |
| Warp over its bound (Regime 2) | Agreement violated (15-state trace) | Safe, complete |
| With crash and resume (`WovenP2_UnaskCrash.tla`) | Safe, complete (13,155,136 states) | Safe, complete (8,819,744); Regime 2: safe, complete (543,144) |
| Three rounds at 4 + 1 | not run | Bounded: no violation in 37.5 M states |
| 4 × 4 | Bounded | Bounded |
| Releases a planted lock on honest Nil precommits alone | Yes (reachable) | No (unreachable, complete); only if the faulty validator joins |

---

## 5. The witness fence (P5 changes 17 to 35)

**5.1 Watermark.** A witness stores, per validator key, the tuple
`(h, seq, mr, lr, lv, digest)`:
- height;
- sequence number of signing operations;
- round (the field is named `max_round`, but the witness stores the accepted request's round,
  not a maximum);
- lock round and lock value;
- SHA-256 of the exact operation, under a versioned prefix. A vote's digest covers its signed
  bytes; an advance's covers (height left, value committed, next epoch).

**(corrected in R1, 2026-11-29)** The stored `max_round`, `lock_round` and `lock_val` can
decrease: an accepted write stores the request's values without comparing them. Only `h` and
`seq` are monotone, componentwise. No argument here depends on round or lock monotonicity at a
witness (R1 review §4). See `refinement/r1-pure-witness.md`, K5 and I1.

**5.2 Witness storage rule (changes 20, 24).** A request is accepted (answered with a receipt)
iff **(corrected in R1, 2026-11-29: "stored" read "accepted")**:
- `h ≥ h_held` and `seq ≥ seq_held`, and
- if `(h, seq) = (h_held, seq_held)`, the whole tuple is equal. An equal tuple is a replay. It is
  answered and nothing is written: the transaction is rolled back. Anything else is refused.

An accepted request with a different `(h, seq)` is stored.

**5.3 One operation per sequence number (Argued, tested).**
- Two sets of 3 witnesses out of 4 share 2. With at most one faulty witness, one of those 2 is
  honest, and by §5.2 an honest witness backs only one digest per `(h, seq)`.
- So two live copies of a signer cannot both be backed for different operations at the same
  `(h, seq)`. Change 24, `limits_probe.py`.

**5.4 Durable request and return on three receipts (changes 25, 26) (Argued, tested).**
- The request is journalled before any witness is asked, and resumed unchanged after a crash.
- A request returns once 3 receipts state exactly it.
- Crash matrix: 826 SIGKILL stops, 0 anomalies.

**5.5 Start-up continuity decision (changes 23, 25, 27, 30, 32, 35). Implemented, Argued and
tested (`test_p5_exact_target.py`, `test_p5_liveness.py`, `test_p5_registration.py`, crash
matrix); model-checked as in §5.9.** Change 35 is the owner's decision O1-32B, EXACT_TARGET
(Revision 3 ruling, 2026-11-25). Let `R` be the signer's recorded state and `J` its journalled
request, if any, validated before the check (`_restore_pending`); the targets are `F = {J, R}`
(or `{R}`), `J` first. A state is the whole tuple `(key, h, seq, mr, lr, lv, digest)`. Query every
witness, counting each configured witness once:
- `c_x` = the answers equal to target `x`, the whole tuple (a matching digest with any other
  field different is not a match);
- `L_x` = the answers holding an older state of the key: `h` and `seq` each no greater than
  `x`'s, not both equal. "Nothing", a conflicting state at the same `(h, seq)` and a newer state
  are not in `L_x`;
- `U` = the witnesses with no usable answer (an answer about another key is none).

**The counts of different targets are never added.** Changes 25 to 32 counted every witness
holding `R` or `J` toward one total and replayed `R`.

The repair (changes 27, 32, 35):
- Only when no target has `c_x ≥ t`. At most one target `x` is chosen, `J` first (with four
  witnesses the preference never decides anything: if both have two exact holders, no witness is
  left behind `R`, so only `J` can be repaired): the first with
  a non-empty digest, `c_x ≥ t − 1` and `L_x ≠ ∅`.
- `x` is sent to the witnesses in `L_x` only. A witness that answers with a receipt equal to `x`
  replaces its earlier answer; one that does not counts as silent. No second target is tried in
  the same check.
- A witness that holds nothing for the key is never written to at start-up.

The decision:

```
start      iff  ∃ x ∈ F : c_x ≥ t                     (after the repair, if one was made)
wait       iff  not start, and ∃ x ∈ F :  c_x + U ≥ t
                   or (digest(x) ≠ "" and c_x + U ≥ t − 1 and c_x + U + |L_x| ≥ t)
mismatch   otherwise                                   (final: quarantine)
```

A wait raises `ExactTargetWait`, whose diagnostic `RECOVERY_WAIT_EXACT_TARGET` (`held_targets`:
each target's full tuple without the key, as canonical JSON, to `c_x`, zero included;
`silent_witnesses`: `U`; `journalled_state`: `J` or null) the node logs on every retry and writes
to its status file. No wait, retry budget or timeout starts a signer. Starting is not signing:
`J` still settles through `settle_pending`, three exact ADVANCE receipts and a durable record
before anything is released.

**5.6 Lemma 3: a stale copy cannot start with at most one faulty witness (Argued; snapshot
scope).**
- Fix `N`, an operation backed before the check began. The copy is stale when each of its
  targets is older than `N` in the order of §5.2, or conflicts with it at `N`'s `(h, seq)`.
- `N` was backed by at least 3 witnesses, so at least 2 honest witnesses hold `N` or later.
  Honest witnesses never go back (§5.2), so they neither hold a stale target nor accept its
  repair.
- That leaves the faulty witness and at most one honest witness, so for every stale target `x`,
  `c_x + |brought up| ≤ 2 < t`. Counting per target only narrows this; the bound is the same
  for the pooled count of changes 25 to 32.
- The queries are not one atomic snapshot. If another live copy backs a newer operation while
  the check runs, the lemma says nothing about it; that is two live copies (§5.3, change 34).

**5.7 What changes 32 and 35 add, and what they cost (Argued, tested).**
- **Change 32:** the replay needs two witnesses that already hold the copy's state. Witnesses
  put back to an older state they once held (restored backups, and wiped witnesses that a second
  copy's late registration wrote to) no longer make up a stale copy's shortfall. The registration
  race (`registration_race_probe.py`, shown on 26a2cc2) is closed; the restored-backup case with a
  lying third witness is refused.
- **Change 35:** the two must hold the **same exact** target; one at `R` and one at `J` are one
  each. The repair may now send `J`, and only after two witnesses hold it exactly.
- **Cost, with one faulty witness too.** The earlier statement here, "with at most one faulty
  witness nothing changes", held for change 32's pooled count and is **withdrawn for change 35**:

  | `R`/`J` | witnesses | change 32 | change 35 |
  |---|---|---|---|
  | D1/D2 | D1 D2 D0 silent | start (D0 brought up to D1) | **wait**, nothing sent |
  | D1/D2 | D2 D2 D1 silent | start, nothing sent | D1's witness brought up to D2, start on the third exact D2 |
  | D1/D2 | D1 D1 D2 silent | start | **wait** (one silent witness, no fault) |
  | D1/D2 | D1 D1 D2 D2 | start | both D1 witnesses brought up to D2, start |

  The third row arises when an honest signer's request reached one witness before a crash and
  one witness is down at the restart; the signer starts once that witness answers. The crash
  matrix with registration measures it: 42 of 826 SIGKILL stops wait (5.1 %), all with `R` held
  twice and `J` once, and all start once the fourth witness answers; 0 anomalies
  (`probes/fence-limits/regression-change35/`). It is the availability cost the owner accepted; no pending-operation recovery that would remove it is
  authorised before O5 (O5.1). Three existing liveness test methods encoded the old outcome and
  now state the wait (`KNOWN_DIFFERENCE_O1_32B`), as do the three method changes made for change
  32 (one holder, two behind and one silent waits; with the fourth holding nothing or another
  state it is final).
- **Remaining, all with two faulty witnesses:**
  - two witnesses restored to exactly a stale target hold it (`c_x = 2`), and one more completes
    three: one that agrees with everything, or an honest witness that is behind (repaired);
  - a copy taken at the registration state starts with three exact holders and no repair, once
    a stray registration puts that state back on two wiped witnesses (one honest witness never
    left it);
  - two live copies at once with two witnesses that forget break the 3-of-4 overlap itself.
  Only an anchor that a restore or a wipe cannot roll back closes these (O5). Change 36 adds one
  (§5.10).

**5.8 Bootstrap registration (change 30) (Argued, tested).**
- A fresh database first queries all four witnesses. It writes nothing unless each holds
  nothing or exactly `(0, 0, −1, −1, Nil, G_key)`. Any other state is a final refusal; a
  silent witness means undecided.
- It then needs all 4 receipts.
- **Consequence:** an honest witness of a registered key never holds "nothing". One that never
  received a request holds `G_key`, an older state, and §5.5 brings it up once two hold the
  same target exactly.
- The accepted restart wait and its sibling case are closed for registered keys. Crash matrix
  with registration on change 30: 826 stops, 0 anomalies, 0 waits. On change 35 it has 0
  anomalies and 42 exact-target waits, which are change 35's cost (§5.7), not this one.
- **Cost:** a new key cannot start while any witness is down.

**5.9 Model-checked (O1, `formal/witness_fence/`, TLC 1.7.4, 2026-11-25 and 26).**
`WitnessFence.tla` models one key, four witnesses with threshold 3, and the witness storage rule
of changes 20 and 24. It has:
- two signer copies, which may be a clone, a second live copy or a fresh database, and may
  crash and restart;
- delivery that is late or lost;
- liars, wipes and restores as faults;
- the §5.5 decision, with switches for change 35's exact-target rule and for the replay rule
  of changes 27 and 32;
- query-first registration;
- a receipt history kept apart from what copies record, so backing is checked on its own.

Properties: one signed operation per sequence number (`NoConflict`); every signed operation
backed (`SignedBacked`); and, with at most one faulty witness, never two operations backed at one
sequence number (`NoConflictBacked`). Results, each with its config and log:
- **One faulty witness** (lying; or wiped and restored at will), every copy behaviour, one
  operation per copy: **safe, complete** under all three rules. Change 35: 2,614,182 and
  15,797,830 distinct states. Changes 32 and 27: 2,724,702 and 16,656,892 each. At two operations
  only the lying witness is run, and those runs are bounded: under change 35, no violation in
  52.3 million distinct states (40 min), **not complete**.
- **The registration race** (the probe's configuration): change 27 is violated (25 states);
  changes 32 and 35 are **safe, complete** (1,822,543 and 1,871,603 states).
- **The residuals of §5.7**, all with two faulty witnesses: violated under every rule,
  change 35 included: exact restore (16 states), a stray registration refilling the registration
  state (20 states, reduced model), two live copies (15 states). With two witnesses that forget,
  two operations can also both be backed at one sequence number even when only one is signed
  (14 to 19 states).
- **No digest binding** (a negative control for change 24): violated, 13 states.

The model's correspondence to the code rests on reading. Liveness is not modelled, so change
35's wait is measured by the tests and the crash matrix (§5.7). The start-up check is one
atomic step.

**5.10 The witness anchor (change 36, open item O5; Implemented, tested, model-checked;
2026-11-26).** Owner's choice: a monotonic anchor per witness, outside the storage a restore can
roll back (design: `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`). Optional per
witness; an unanchored witness and its signers behave exactly as before (protocol 2).

- **Anchor.** Per witness: identity, generation `g`, a counter `n` that rises with every
  acknowledged write, and per key `(c_k, h_k, seq_k, sd_k)`, where `sd_k` is SHA-256 over the whole
  tuple `(key, h, seq, mr, lr, lv, digest)`. Assumption **A**: no fault rolls the anchor back (a
  TPM or HSM in deployment; a file the tests never restore here).
- **Authority.** Every storage decision of §5.2 reads the anchor: an equal `(h, seq)` is a replay
  iff `sd` is equal. A write binds the anchor before its receipt (intent, anchor, row). At start-up
  a row is kept iff its counter and `sd` equal the anchor's. A key whose row is gone is answered
  from the anchor (`h`, `seq`, `sd`, "anchored-only"); a signer counts it as an exact holder of
  target `x` iff `sd = sd(x)` (collision resistance makes this whole-tuple equality).
- **Lemma 4 (an anchored witness never forgets).** Under A, an honest anchored witness that has
  given a receipt for a state `v` of a key answers, and decides, on a state at or after `v`,
  whatever happens to its database. *Argument:* the anchor is advanced before the receipt and only
  goes forward (`advance` refuses a state not ahead); answers and decisions read the anchor.
  Model: `NeverForgets`.
- **Consequence (Argued from Lemma 4; model-checked complete for all three residuals in reduced
  models, and bounded in the full model for two live copies, below).** With anchored witnesses, a wiped or restored witness is no longer a faulty
  witness for §5.3 and Lemma 3; it is an honest one whose cache is cold. The three residuals of
  §5.7 need two witnesses that forget, so under A they need two faulty witnesses of another kind
  (liars), which the threshold does not claim to survive.
- **Re-enrollment.** A lost anchor is never reset: the witness comes back under `g + 1` with a new
  key, refusing the keys it must seed (`anchor_unseeded`, which counts as silence). Signers pin
  `g`; receipts of another generation are silence. **Seeding** needs nonce-bound signed answers from
  **every** other witness, all for one exact state. *Argument:* an operation `N` backed before
  seeding began is held, at `N` or later, by at least two of the three others (three of four backed
  it); with at most one liar, one of them is honest and never goes back; all three agreeing on `S`
  makes `S` at least `N`. Two of three can be the liar and an honest witness that is behind.
- **Quiet period (found by the model).** A signer counts receipts only within one exchange round
  (at most 2.5 s). A re-enrolled witness takes no seed for 5 s after its anchor is made, so no round
  can combine a receipt from its old generation with one given after the seed. Without that rule,
  one liar, an old receipt still in a copy's hand and the seeded witness backed two operations at
  one seq (`results/an1_liar_replace.no-quiet.out`).
- **Costs.** One anchor write per acknowledged write: on this host a signed operation takes a
  median 11.5 ms anchored against 8.1 ms unanchored, +3.4 ms (`probes/witness-anchor/anchor_cost.out`,
  120 operations per arm, a file anchor; a TPM NV write is slower); a start-up query waits for every answer (at
  most one exchange deadline) when the set is anchored; seeding is blocked while any other witness
  is down or disagrees (it is retried after the repair in the same start-up); two lost anchors in
  one witness set cannot be seeded (the keys wait for an out-of-band decision).

Model-checked in `formal/witness_fence/WitnessAnchor.tla` (results in its README):
- the exact-restore and stray-refill residuals are safe and complete with the anchor and violated
  without it, one live copy at a time, **in reduced models** (no crash or resend, each copy its own
  operation; the reductions in which §5.7 first showed them; the controls reproduce them on the
  same module);
- one liar with one replaced witness is safe and complete (full model, one operation per copy);
- the third residual, two live copies with two witnesses that forget (restored, or wiped with a
  stray registration), is safe and complete with the anchor **in the reduced model** (no fresh
  database, crash or resend, each copy its own operation; 130,441 and 1,409,572 distinct states),
  whose unanchored controls are violated in 15 states. In the **full** model it is **bounded only**
  with the anchor: no violation in 40 minutes (69,634,978 distinct states), not complete; without
  the anchor it is violated in 15 states (`xf2_restore`, §5.9; `ac_f2_restore` on this module);
- two witnesses wiped and restored at will, full model at one operation per copy, is also bounded
  only: no violation in 40 minutes (54,927,684 distinct states), not complete;
- an anchor that can be rolled back and a two-of-three seeding rule are both violated (negative
  controls).

**5.10a One deadline per witness round, and an elapsed-time quiet period (change 37, 2026-11-27;
Implemented, tested on real processes).** Owner's decision after the gate model found it
(`WitnessRecoveryTime.tla`, `rt_adv_spread4`, recovery off).
- **The gap.** Change 36's quiet period separates a re-enrolled witness's old-generation receipts
  from its seeded ones only if every round counts receipts within a window shorter than the
  quiet period. But `_rpc_all` gave each exchange its own deadline from its own launch, and took
  the round's deadline after its launch loop, so a pause inside that loop spread a round without
  bound. On real processes on `75d3d40`, with a liar, a re-enrolled and seeded witness and a
  partition, two copies were both backed at one sequence number
  (`test_two_copies_are_never_both_backed_at_one_sequence_number_across_a_reenrolment`). Only one
  witness refused, so change 34's duplicate-signer halt did not see it. The quiet period also read
  wall time, so a forward clock step shortened it.
- **The rule.**
  - A round has one absolute deadline on `round_clock()` (`CLOCK_BOOTTIME`: never stepped, slewed
    within `CLOCK_RATE_ERROR`, counting suspend), set before its first exchange is dispatched, of
    one exchange deadline plus 1 s (2.5 s).
  - Nothing is dispatched after it, every exchange ends at it, and a reply read after it is no
    reply. A round that runs out backs nothing, and the journalled request stays pending,
    unchanged.
  - The quiet period runs on the witness's `time.monotonic()` from the start of its process. It
    starts again in full at every process start until it has once run its whole length, which the
    anchor then records (`quiet_done`).
  - The start-up check is one decision with its own window, `WITNESS_DECISION_LIMIT_S = 4.0` s.
    Every round and exchange it makes (first query, seeding, re-query, change-35 repair) ends by
    then. The contract review of the first change-37 commit (`f381271`) found that, with only each
    round bounded, a pause between the first query and the repair let a start count an answer from
    before a re-enrolment and a receipt from after the seeding: a conflicting start
    (`StartupWindowTest`, reproduced on `f381271`). A check that runs out is undecided, not a
    mismatch.
  - `check_timing_bounds`, at import, at every round and at every start-up check, requires
    `window · (1 + ρ) < quiet · (1 − ρ)` with `ρ = CLOCK_RATE_ERROR = 0.001`: 2.5025 s and
    4.004 s, each below 4.995 s.
- **Why it closes bound (2) of §5.11.** Every counted receipt was given after the round started
  (its request was sent after that) and read before the deadline, so one round's counted applies
  fall within `round_limit · (1 + ρ)` of real time (a start decision's within
  `decision_limit · (1 + ρ)`). A re-enrolled witness can give countable
  evidence only after `quiet · (1 − ρ)` of real time from its process start, which is after its
  re-enrolment. That is the model's `SPREAD < QUIET` (`rt_adv_spread3`, `rt_ttl3_spread3`
  complete and safe; these, like all the model's completed runs, are without clock skew, and skew
  rests on the written containment argument). The model treats the start-up check as one atomic
  step, which is why the start-up gap above was found in review, not by the model.
- **Tests.** `verification/test_p5_round_deadline.py` has 12 tests; all fail on `75d3d40` and pass
  after the change. `guard_mutations.py` removes each of the seven guards in turn, and its aimed
  test then fails. The tests cover:
  - a round paused in dispatch past its deadline;
  - a reply delayed past it from an exchange launched on time (the witness applied the request);
  - a witness restarted in its quiet period;
  - a wall-clock step;
  - the two copies;
  - a start across a re-enrolment (a pause between the start-up check's rounds);
  - each guard: a late reply discarded in its thread, a reply returned late after its read, and a
    misconfigured round or decision refused;
  - the bound and the clock.
  Every existing P5 suite passes; results are in `probes/round-deadline/`.
- **Follow-up (owner's review of `9a4fed9`; `tests-approved` held).**
  - **Anchored mode fails closed.** The round clock is `CLOCK_BOOTTIME` only if the OS has it and
    reading it works (`probe_round_clock`); otherwise it is `time.monotonic()`, which may stop
    during a suspend. A client with any anchored endpoint, one in a mixed set included, now
    refuses to run without the suspend-aware clock. An unanchored set keeps the fallback.
  - **The start-up window is checked before returning.** `verify_continuity` checks its window
    once more before it returns either result. A check that finished after its window is
    undecided: a signer paused after its first query's replies were in, and resuming after the
    window, stays quarantined and undecided where it would have started or taken a final
    mismatch.
  - **Tests.** The test file now has 16 tests; the 4 new ones fail on `9a4fed9`. Nine guards are
    each caught by their aimed test (`guard_mutations.out`).
- **Limits.** Rate error above `ρ` is outside the bound. So is a hypervisor pause: whether the
  guest's `CLOCK_BOOTTIME` counts the paused time depends on the hypervisor's clock source, and
  it is untested. Unanchored witness sets may run on the `time.monotonic()` fallback, which may not
  count a suspend; nothing there rests on the quiet period.

**5.11 Pending-operation recovery (open item O5.1; Proposed, research only; Argued; model-checked
as below; not implemented).** Owner's choice option 1 (2026-11-26); design:
`docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md`. The case is change 35's wait with
answers `R, R, J, silent`: 42 of 826 crash-matrix stops, and `probes/recovery-o5-1/` checks that
**all 42** have exactly that shape (in the change-35 and change-36 logs).

- **Rule.** Only on an anchored witness set, when change 35 neither starts nor repairs, the answers
  are exactly `R` twice, `J` once and one silent, and `J` is this signer's own journalled successor
  of `R`. (1) *Authorise*: three fresh, signed, nonce-bound answers from three distinct witnesses,
  bound to the signer, the generations, exact `R` and `J` and the recipients' challenges; held in
  memory only. (2) *Apply*: `J` goes to the two `R`-holders only; each applies it only while it
  still holds exactly `R`, or replays exact `J`. (3) *Start*: only on three exact receipts for `J`.
- **No mixed count, no timeout, no genesis-only rule, no second record.** The start is three exact
  receipts of one state; the pattern only decides whether `J` is sent.
- **Lemma 5 (Argued).** With anchored witnesses (assumption A) and at most one liar, any two sets
  of three witnesses share an honest one, which holds one state per `(h, seq)` and never goes back,
  so no two operations at one sequence number both get three receipts, whatever rule a signer
  follows; and a copy that forms the pattern for `J` while an operation `N ≠ J` beyond `R` is backed
  would need two honest witnesses below `N`, of which there is at most one. The recovery's safety
  rests on the anchor (as change 35's does against two restored witnesses), and what it adds is
  availability.
- **Crash between the two applications.** The answers become `R, J, J, silent` (or a variant), and
  change 35's repair resumes the same `J`; a lost first application leaves `R, R, J, silent` and a
  fresh authorisation.
- **Silence is not proved.** The witnesses cannot verify the fourth's silence. Safety does not rest
  on it: the model lets the silent witness hold anything, a newer state included, and an
  authorisation with an honest silent witness down and ahead is reachable (`rck_silent_honest_ahead`,
  and `rck_silent_conflict` with the other copy's operation; the first check, `rcr_silent_ahead`,
  read the wrong witness).

Model-checked in `formal/witness_fence/WitnessRecovery.tla` (results in its README, "Recovery"):
- reachable: recovery; resumption of the same `J` after a crash between the two applications; an
  authorisation with an honest silent witness down and ahead, and holding the other copy's
  operation at `J`'s sequence number;
- controls violated: no recipient check (`NeverForgets`); a start on two receipts (`SignedBacked`);
  the anchor disabled with two restored witnesses (`NoConflict`, with recovery on and off alike:
  change 35's own residual);
- safe and complete: no faults, one operation per copy (11,284,066 distinct states), with the
  receipt checks too (`ReceiptsAreReal`, `RecoveryStartsOnItsReceipts`; these nearly restate the
  model's bookkeeping, so they check it rather than the design);
- time-limited, no violation in the explored states (10.5 to 64.2 million distinct states each):
  no faults at two operations per copy; one liar with one or two live copies at one operation,
  and with one live copy at two; two restored witnesses with two live copies at one operation, and
  with one live copy at two; one replaced witness, alone (40.7 million) and with a liar (17.2 million);
- inconclusive: the anchor disabled with one restored witness, recovery on against off. Both runs
  are time-limited with no violation, so the model gives no evidence that the recovery is weaker
  than change 35 there, and no proof that it is not.
- **Not shown:** a complete run with a liar; liveness; that the 42 waits become starts on real
  processes (no code).

**Regression tests, written before the code (2026-11-27; Measured on a test oracle, not on an
implementation).**
- **The suite.** `verification/test_p5_recovery_o5_1.py` has 32 tests on four real anchored
  witness processes. They fix the interface in the design document and cover:
  - recovery with one witness down;
  - ineligible authorisation (client side, and forged requests to the recipient), one input at a
    time;
  - the recipient's recheck;
  - three exact receipts;
  - a real SIGKILL at each write boundary;
  - competing copies across a re-enrolment.
- **Results.** On change 36 all 32 fail, and the recovery test fails at the recovery step after
  its setup reached the `R, R, J, silent` wait. On the oracle (a patch applied only to a temporary
  copy of the runner) all 32 pass. Three mutation controls each make every one of their target
  tests fail: no recipient check, a start on two receipts, and a challenge that outlives the
  quiet period.
- **Crash matrix.** Anchored, 826 cases. With recovery off on change 36: 0 anomalies and 42
  exact-target waits, the same 42 stops as unanchored and all of the recovery pattern. With
  recovery on, change 36 is refused up front. On the oracle, two runs each gave 0 anomalies and 41
  resumed by recovery, the same `J` every time. The 42nd stop (a different one in each run) had
  the excluded shape `R, J, older, silent`: one witness gave no receipt for two requests in a row
  in life 1 (`life1_replies.out`; why is not recorded). Every stop that reached the pattern
  resumed. Reported under the owner's revised criterion: 41 resumes at the 42 baseline stops in
  each of those two runs, one stop per run forming the excluded shape.
- **Availability criterion (owner, 2026-11-27).** Acceptance is a replay of the 42 baseline stops
  with controlled delivery: every ADVANCE outside a crash point goes to every witness it is
  addressed to, one after the other, each reply awaited. Command: `python3 -I docs/research/probes/fence-limits/crash_matrix.py verification <dir> --jobs 3 --registration --anchored --controlled --stops-from docs/research/probes/recovery-o5-1/crash_matrix_anchored.off.out` (add `--recovery`,
  with the oracle's directory in place of `verification`, for the on runs). Logs are in
  `probes/recovery-o5-1/`:
  - `replay42_controlled.off.out` and `.off.run2.out`: on change 36 with recovery off, `SUMMARY: 42
    cases, 0 with anomalies, ... 42 exact-target waits (change 35), 0 resumed by recovery`, with
    `SHAPE (life 2) 42 R,R,J,silent: waited`;
  - `replay42_controlled.on.oracle.out` and `.run2.out`: on the oracle with recovery on, `SUMMARY:
    42 cases, 0 with anomalies, ... 0 exact-target waits (change 35), 42 resumed by recovery`, the
    same `J` with the fourth witness down.

  The load matrix counts the life-2 shapes and requires zero new anomalies. In the third load run
  on the oracle (`crash_matrix_anchored.on.oracle.run3.out`; the command without `--controlled`
  and `--stops-from`), `SUMMARY: 826 cases, 0 with anomalies, ... 42 resumed by recovery`; its
  `SHAPE` lines show 614 started, 142 started after a start-up repair, and the 28 planned
  two-down waits.
- **Finding.** Two recipient checks overlap across a re-enrolment: the challenge's expiry, and
  the retired generation once the roster act reaches the recipient. While a recipient's view lags
  the roster act, only the expiry stops a copy from **starting** on a quorum that conflicts with
  another copy's (it then signs nothing: settle re-attests and change 34 halts it).
- **Promotion gate (owner, 2026-11-27): no conflicting starts.** Two copies of one signer never
  start on different operations at one sequence number, even if settle would stop one from
  signing. The model or proof must cover a recipient with a stale generation list, delayed
  delivery, re-enrolment and the time between applying `J` and starting. If the challenge's
  expiry supplies the guarantee, it must show that an old authorisation is unusable before the new
  generation can contribute to a conflicting start, with clock skew and work in flight. Expiry
  only invalidates an authorisation. O5.1 is on hold for runtime implementation; the oracle is
  kept as a reproducibility fixture.
- **The gate model (2026-11-27; Model-checked within a horizon, Argued beyond it).**
  `formal/witness_fence/WitnessRecoveryTime.tla` has explicit time, drifting witness clocks,
  stale roster views, late requests and evidence, two-step seeding and unbounded pauses; results
  are in its README.
  - **The oracle's conflicting start is reproduced** (`rt_ctl_ttl_long_stale`, expiry past the
    quiet period with a stale recipient view), and so is the boundary `TTL = QUIET`
    (`rt_ttl4_q4_s0`).
  - **No conflicting starts needs two bounds:** `TTL + ε < QUIET − ε` (challenge expiry against
    the quiet period, each on its own witness's clock) and a window on every ordinary `ADVANCE`
    round shorter than the quiet period.
  - **The second bound is not enforced by change 36.** A pause inside `_rpc_all`'s spawn loop
    spreads a round. Without it the gate fails with the expiry respected
    (`rt_ttl3_spread_unbounded`: another copy's ordinary round for `K` spans the re-enrolment),
    and change 36's ordinary path alone starts two operations (`rt_adv_spread4`). **Change 37 (§5.10a) now enforces it**,
    with a round of at most 2.5 s against the 5 s quiet period on non-stepping clocks.
  - **With both bounds,** the runs are complete and safe: `rt_ttl3_q4_s0`, `rt_ttl3_spread3` (the
    round window at its edge) and `rt_ttl_only_nogen`
    (and `rt_adv_spread2`, `rt_adv_spread3` for the ordinary path alone). The combined run
    `rt_all_ttl3_spread2` is time-limited.
  - **Where (1) is not needed:** `rt_gen_only_atomic` (expiry 9, the roster act reaching every
    witness at the re-enrolment) and `rt_noliar_ttl_long` (no liar, both bounds broken) are also
    complete and safe.
  - **Skew** is covered by the zero-skew runs with `TTL + 2·SKEW` and `QUIET − 2·SKEW`, which
    contain every behaviour with skew. A direct skew run (`rt_ttl0_q4_s1`) is time-limited and
    inconclusive, so the tightness of those terms is not shown.
  - **The invariant argument** in that README extends the result beyond the horizon, for one
    re-enrolment and one liar.
  - **Clock assumption (met by change 37, §5.10a).** Until change 37 the quiet period read wall
    time (`enrolled_at` plus 5 s against `time.time()`), so it needed a clock that does not step.
    It now runs on the witness's `time.monotonic()` from the start of its process and starts again
    in full at every process start, until the anchor records that it has once run its whole length
    (`quiet_done`). Ordinary rounds and start-up decisions are bounded on `round_clock()`
    (`CLOCK_BOOTTIME`, set before the first exchange), and a client with any anchored endpoint
    refuses to run without a working `CLOCK_BOOTTIME`. What the bound still assumes: a rate error
    of at most `ρ = 0.001`; a hypervisor pause is untested (whether the guest's `CLOCK_BOOTTIME`
    counts it); skew between witnesses rests on the containment argument above.

**5.12 The Rust kernel, milestone 1: the unanchored ADVANCE transition and the parity relation
(2026-11-28; Measured, with one Proved lemma).**

This section states, as equations, the witness transition that `kernel/woven-kernel` implements
and the relation the harness `verification/kernel_parity/` checks between it and the reference.
The reference is the pinned handler: `verification/run_p5_multiheight_testnet.py`, sha256
`7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d`, `Handler.handle` (lines
1923 to 2005) with `witness_request_storable`, `witness_store_advance` and `sign_witness_receipt`.
Design: `docs/superpowers/specs/2026-11-28-rust-kernel-design.md`. Evidence:
`docs/research/probes/kernel-m1/`.

- **State and inputs.** For a witness with id `W`, bound key `K` (the key mapped to the client's
  certificate pin) and seed `s`, the state for that key is `w ∈ {⊥} ∪ Watermark`, where a
  watermark is `(h, q, mr, lr, lv, d)`: height, max sequence, max round, lock round, lock value
  (a string of code points) and operation digest (§5.1). One step takes the bytes `x` a client
  sends and returns `(outcome, error, w', B, σ, L)`: an outcome in {receipt, refusal, silence,
  out_of_scope, excluded}, a refusal string or nothing, the stored state after the step, the
  signed body, the signature and the response line. Nothing is stored except on a write
  (below), so `w' = w` on every other path.
- **Read rule.** `R(x)` is the shortest prefix of `x` reached in 4,096-byte reads that ends in
  `\n` or is at least 65,536 bytes long, or `x` itself if the data ends first:
  `b₀ = ε; bᵢ₊₁ = x[0 : min(|x|, 4096·(i+1))]`, stop at the first `i` with `bᵢ` ending in
  `\n`, `|bᵢ| ≥ 65,536` or `bᵢ = x`. With fixed 4,096-byte reads the cap is exactly 65,536 bytes
  (milestone 2 covers variable TCP segmentation).

  **(corrected in R1, 2026-11-29)** This is the fixed-chunk case. For any chunk split
  `c₁, c₂, …`, each chunk at most 4,096 bytes (under TLS, at most the rest of one record), the
  frame is the first prefix `c₁ ⋯ cᵢ` that ends in `\n`, or holds at least 65,536 bytes, or is
  followed by EOF.
  - A newline ends the frame only at a chunk end.
  - A frame can reach 65,535 + 4,096 bytes.
  - See `refinement/r1-pure-witness.md` §1.3.
- **Parse.** `J = loads(utf8⁻¹(R(x)))` with CPython's `json.loads` semantics: duplicate keys keep
  the last value; integers are unbounded but more than 4,300 digits (sign not counted) raise
  `ValueError`; `NaN`, `Infinity` and `-Infinity` are floats; `\uD800`-style lone surrogates are
  kept as code points; an escaped high surrogate followed by an escaped low surrogate combines;
  whitespace is exactly space, tab, CR and LF; a BOM, leading zeros, trailing data or a raw
  control character (U+0000 to U+001F) inside a string is an error. **D2:** the depth `δ(J)`
  counts the root container as 1; the kernel returns `excluded/depth_cap` when `δ > 1,000`. The
  reference parses up to about 10,000 levels and beyond that raises an uncaught `RecursionError`,
  so the boundary differs between CPython 3.12.3 (9,998 fails) and 3.13.18 (10,000 fails) and
  with stack depth; this is the one intended divergence and is excluded from parity.

  **(corrected in R1, 2026-11-29)** The cap acts on the left-to-right **scan**, not on `J`. The
  result is `excluded` when the scan opens a 1,001st nested container before any syntax error,
  whether or not the rest would parse. `[]` at depth 1,001 counts too. The scan depth equals
  `δ(J)` whenever the input parses.
- **Dispatch (in this order).**
  1. `R(x) = ε`, invalid UTF-8, a parse error or a top-level value that is not an object →
     **silence** (nothing sent).
  2. `J.op = "PING"` → **out_of_scope** (answered before the key check).
  3. `J.key_id` is not the string `K` → **refusal** `cross_validator_spoof_refused`.
  4. `J.op = "ADVANCE"`:
     - `J.v` is not Python-equal to 2 (an integer 2 or a float equal to 2.0 passes; `true`
       does not) → **refusal** `unsupported_protocol`;
     - `¬S(J)` → **refusal** `bad_request`, where `S(J)` (`witness_request_storable`) is:
       `h, q, mr, lr` are integers and not booleans; `0 ≤ h < 2^63`, `0 ≤ q < 2^63`,
       `−1 ≤ mr < 2^63`, `−1 ≤ lr < 2^63`; `lv` is a string with `0 < |utf8(lv)| ≤ 4,096`
       bytes and no lone surrogate; `d` is exactly 64 characters from `0-9a-f`;
     - otherwise the store rule `T(w, r)` with `r = (h, q, mr, lr, lv, d)` from `J`:
       - `w = ⊥` → **write**: `w' = r`;
       - `h < w.h ∨ q < w.q` → **refusal** `monotonic_regression`;
       - `(h, q) = (w.h, w.q)` and `(mr, lr, lv, d) = (w.mr, w.lr, w.lv, w.d)` (code-point
         equality, no normalisation) → **replay**: a receipt for `w`, `w' = w`;
       - `(h, q) = (w.h, w.q)` otherwise → **refusal** `conflicting_equal_sequence_advance`;
       - otherwise → **write** `w' = r` (the rounds may go down).
  5. `J.op = "QUERY"` (with the bound key) → **out_of_scope**.
  6. Otherwise (including `SEED` and `SEED_CHALLENGE` on an unanchored witness, a non-string or
     missing `op`) → **refusal** `unknown_op`.

  **(corrected in R1, 2026-11-29)** `out_of_scope` above describes M1's comparison only. The
  specification (`refinement/r1-pure-witness.md` §1.4) defines all three cases that M1 left
  open, and milestone 2 implements them (`woven-witness/src/server.rs` 146, 153, 156–159):
  - **The pin**, before any read. An unknown pin gets
    `{"ok":false,"error":"unauthorized_client_pin"}\n`, and nothing is read, executed or
    stored.
  - **PING** gets `{"ok": true, "witness_id": …, "tls": "TLSv1.3"}\n`.
  - **QUERY** gets a receipt of the stored state, or of `(0, 0, −1, −1, "Nil", "")` for a key with
    nothing stored, and changes nothing.
- **Receipt (protocol 2).** For the watermark `u` that a write or replay leaves:
  `B = C({"v":2,"w":W,"k":K,"h":u.h,"seq":u.q,"mr":u.mr,"lr":u.lr,"lv":u.lv,"d":u.d})`, where `C`
  is `json.dumps(·, sort_keys=True, separators=(",",":"))` with `ensure_ascii` (key order
  `d, h, k, lr, lv, mr, seq, v, w`; `"`, `\`, `\n`, `\r`, `\t`, U+0008 and U+000C have their
  short escapes; every other code point outside U+0020 to U+007E is `\uXXXX` in lower-case hex;
  code points above U+FFFF are surrogate pairs). `σ = Ed25519_sign(s, B)` (RFC 8032,
  deterministic). The response line is `D(...) + "\n"`, where `D` is default `json.dumps`
  (insertion order, separators `", "` and `": "`, `ensure_ascii`) of `ok=true, v=2, witness_id,
  key_id, height, max_seq, max_round, lock_round, lock_val, op_digest, sig_hex`; a refusal line is
  `{"ok": false, "error": "<e>"}\n`. Golden values: plan `docs/superpowers/plans/2026-11-28-rust-kernel-m1.md`.
- **Lemma (D1 equivalence; Proved).** If the configured key `K` fully matches
  `[A-Za-z][A-Za-z0-9_.-]{0,63}` and is not one of `True`, `False`, `None`, `nan`, `inf`, then the
  reference's test `str(J.get("key_id", "")) == K` holds iff `J.key_id` is the string `K`.
  *Proof.* `json.loads` yields only `None`, `bool`, `int`, `float`, `str`, `list` and `dict`. Their
  `str()` forms are `None`; `True`/`False`; a decimal numeral, which starts with a digit or `-`;
  for a float, a numeral starting with a digit or `-`, or `inf`, `-inf`, `nan`; for a list or dict,
  text starting with `[` or `{`. Each either starts with a character outside `[A-Za-z]` or is a
  reserved name, so none equals a conforming `K`; and a missing key gives `""`, which does not
  conform. For a string, `str` is the identity. ∎ So the kernel may treat every non-string
  `key_id` as a mismatch without computing Python's `repr`.
- **Parity relation (what is checked).** For a vector `v` (witness, `K`, `s`, initial state, steps
  `x₁ … xₙ`), each implementation runs the steps in order from the initial state and records one
  observation per step. Write `cj(·) = json.dumps(·, sort_keys=True, separators=(",",":"),
  ensure_ascii=True)`. The comparator requires, for every expected step of every vector: both
  observations exist and are unique; if the kernel says excluded, then `error = depth_cap` and
  `δ(R(xᵢ)) > 1,000` (else a bad exclusion); out_of_scope on both sides is counted, on one side a
  disagreement; otherwise `cj(fₚᵧ) = cj(f_rs)` for each of the six fields `outcome, error,
  watermark_after, signed_body_b64, sig_hex, response_line_b64`. A run fails if no vector is given,
  on any disagreement or bad exclusion, and (in the suite) unless the pinned counts are reached.
  The reference side executes the pinned handler's own source (and the daemon's `sign_receipt`
  closure) compiled from the exact hashed bytes, with stand-ins for the socket only.
- **Evidence (Measured, 2026-11-28; `probes/kernel-m1/`).**

  | Source | Vectors | Compared | Out of scope | Excluded (D2) | Disagreements |
  |---|---|---|---|---|---|
  | Hand-written | 73 | 72 | 2 | 2 | 0 |
  | Captured, P5 campaigns C1 to C4 | 136 | 1,368 | 292 | 0 | 0 |
  | Seeded mutations, seed 20261128 (17 operators) | 8,000 | 22,120 | 8,498 | 0 | 0 |
  | Extended run, seed 1990529179 (CPython 3.13.18) | 74,000 | 205,174 | 77,688 | 0 | 0 |

  On CPython 3.13.18 and 3.12.3 for the first three rows. Signatures: on every compared receipt
  the pure-Python, the OpenSSL (3.0.13, the one build used for signing) and the Rust
  (`ed25519-dalek` 3.0.0) signatures are identical. The adapter reproduced the real daemon's
  replies byte for byte on all 135 ordered captured vectors. Seven planted faults in the kernel
  (monotonic check, equal-sequence check, last-key-wins, `ensure_ascii`, key sorting, bool as
  integer, silence) are each caught at their intended (vector, field) comparison.
- **Not established here.** Parity is agreement on the cases exercised, not a proof of
  equivalence and not a statement about the protocol's safety. Transport (TLS, pins, framing
  under variable segmentation) is milestone 2; signature verification and its acceptance policy
  (O12), the anchored witness (protocol 3) and the signer and consensus transitions are later
  milestones. Constant-time behaviour of the Rust signer is not measured.

**5.13 The Rust witness, milestone 2: invariant R, the transaction, the framing function and the
serializability check (2026-11-29; Measured, with the statements below Argued from the code and
the spec; nothing here is Proved at the code). Updated for M2.1 on 2026-11-30: storage health
and quarantine, the normative sequence, and R stated over it (spec §12).**

Design: `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` (spec below). Code:
`kernel/woven-witness/src/{store,framing,server}.rs`. Evidence:
`docs/research/probes/witness-m2/README.md`. The reference is the pinned runner of §5.12, run as
a witness process (`--witness cfg`); the oracle is its unmodified client
`PinnedMTLSWitnessClient`.

- **State (M2.1, owner rulings D2 and D3, spec §12.3; code at `951fd60`).** One witness `W`
  holds a database `D: Key → {⊥} ∪ Watermark` (§5.1; ⊥ is no row) and, in Rust only, a health
  `H ∈ {Healthy} ∪ {Quarantined(r)}` inside the store's mutex-guarded value, with `r` one of
  `startup_barrier`, `barrier`, `commit`, `rollback`, `query_in_transaction`, `readback` and
  `poisoned` (the last in test builds only). A process starts only if no marker
  `<db_path>.quarantined` is present, the synchronous readback gives `3`, and the startup
  barrier `B` succeeds. Then `H = Healthy`; otherwise it exits 3. `S` is the store rule `T` of
  §5.12 (`store_rule`), with outcomes `write`, `replay`, `refuse(e)`. **Superseded:** the M2 flag
  `u ∈ {certain, uncertain}`, with `u = uncertain` at start and cleared by a later successful
  `B` (the M2 text of this section, at `fd9d860`).
- **The normative sequence (spec §12.5).** A receipt or signed QUERY answer is emitted only
  along
  `CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit`.
  - For a fresh write all five steps occur, in this order.
  - For an exact replay and for QUERY, CommitSuccess is that of the earlier write that stored
    the row. BarrierSuccess is that write's own barrier if it ran in this process. Otherwise
    it is this process's startup barrier: the row may have been written by an earlier process,
    including one that died between the two (R1c's `crash_after_commit`), one recovered by an
    operator, or the Python reference in the interop cases. The request itself runs
    AuthorizeReceipt → Sign → Emit with no barrier. A QUERY of ⊥ has no CommitSuccess, and R is
    vacuous for it: the nothing-state backs nothing (CI-0).
  - AuthorizeReceipt checks `H = Healthy` under the store mutex and returns a `SigningPermit`
    that holds the mutex guard. Sign is computed while the permit is held. The permit is dropped
    before Emit, the write to the socket.
- **Invariant R (spec 5, stated over the sequence since M2.1).** For a key `k` and a state `x`:
  `ReceiptEmitted(k, x) ⟹ ∃ t < t_emit : DurableCommit(k, x, t)`, where `DurableCommit(k, x, t)`
  means that `CommitSuccess` and `BarrierSuccess` for the write of `x` both completed by `t`, not
  that the `COMMIT` call alone returned. For a replay or QUERY the commit is the earlier one that
  stored `x`. **The converse is deliberately not required**: a commit whose receipt is lost (a
  crash after `COMMIT`, a dropped connection, a failed barrier) is legitimate and is exercised
  (C6 to C8). R has two forms:
  - **R_crash** (process crash): `DurableCommit` is "visible to every later open after a SIGKILL".
    Measured by the SIGKILL matrix (C1 to C11, C3.n, C5.n) on both witnesses.
  - **R_power** (power loss): `DurableCommit` is "on stable storage". It holds only under these
    assumptions: an honest `fsync` on the file and on the directory; a POSIX-conforming
    filesystem (ext4 or xfs with default journaling); SQLite's unix VFS; and no ignored
    directory-sync error on SQLite's own descriptor (errseq reports a writeback error once per
    file description, so the barrier's fresh descriptor cannot see an error SQLite received and
    ignored: a residual hazard, not a property relied on); and **a sticky directory-sync failure**
    (final review I2, below; since D2 used only for a start after an observed fault).
    **Not demonstrated by SIGKILL.**
  - **The fresh-descriptor sticky-failure assumption (final review I2), now scoped to a start
    after an observed fault.** On Linux a descriptor opened after a writeback error does not see
    that error (errseq). So a `B` that succeeds on a freshly opened descriptor proves an earlier
    unlink durable only if the filesystem keeps failing after a writeback error until it is
    repaired, as ext4 (journal abort) and xfs (shutdown) do in practice. In the M2 code this
    justified clearing `u` within a process (the M2 rows "`u = uncertain`, `B` ok → receipt").
    **Since D2 it is not used within a process**: quarantine never clears, and no later `B`
    makes a receipt path sign. It stays listed for the restart after an observed fault, as one
    of the two justifications of the restart premise below. The S7 measurements inject `EIO`
    with strace, which fails the system call without a writeback failure in the kernel, so they
    do not exercise it. The M2 "OWNER DECISION, not implemented" (a latch until an operator
    restarts) is decided by D2: it is the quarantine, the marker and DG-Q.
  - **The restart premise (R1c, `docs/research/refinement/r1c-quarantined-store.md` §4.6–§4.8,
    §7).** A start takes the stored rows as established (`start`'s `D := X`). At the code this
    needs R_power, and, after an observed fault, either operator recovery under DG-Q
    (diagnosis, `PRAGMA integrity_check`, reconciliation against trusted evidence; spec §12.3) or
    the sticky-failure assumption. L-H, R-abs and the run-level simulation of `S_A` rest on it.
    It is not discharged by code: DG-Q is a deployment gate, and a local marker is not proof of
    recovery (the marker lives on the storage that faulted).
    Physical power-loss qualification is a separate deployment gate. The reference's
    `synchronous=FULL` with DELETE journaling does not sync the directory after the journal
    unlink, so R_power can fail for the reference (recorded as a known limitation).
- **The transaction as equations (spec 5 and §12.3, `store.rs` at `951fd60`).** For an ADVANCE
  with fields `r` for key `k`, let `w = D(k)` read inside `BEGIN IMMEDIATE`. The step maps
  `(w, r, H)` to `(D'(k), reply, H')`, with `D'(j) = D(j)` for every `j ≠ k`. `Q(x)` abbreviates
  `Quarantined(x)`. A transition to `Q(x)` happens only from `Healthy`; once quarantined, the
  first reason stays.

  | Case | `D'(k)` | reply | `H'` |
  |---|---|---|---|
  | `H = Q(·)`: checked under the mutex before `BEGIN IMMEDIATE`; nothing is read or written | `w` | silence | `H` |
  | `BEGIN IMMEDIATE` fails (busy past 5 s, I/O error; H10) | `w` | silence | `Healthy` |
  | a statement in the `try` fails before `COMMIT` (the row read, the write; H14), and no transaction is left open (SQLite rolled back itself, or a `ROLLBACK` succeeds) | `w` | `storage_error` | `Healthy` |
  | the same, and that `ROLLBACK` fails (H14) | `w` (the transaction may stay open) | silence | `Q(rollback)` |
  | `S(w, r) = refuse(e)` (H11, H13), `ROLLBACK` ok | `w` | refusal `e` | `Healthy` |
  | `S(w, r) = replay` (H12), `ROLLBACK` ok | `w` | `receipt(w)`, signed under the permit | `Healthy` |
  | `S(w, r) ∈ {refuse(e), replay}`, `ROLLBACK` fails | `w` | `storage_error`, or silence if a second `ROLLBACK` fails too | `Q(rollback)` |
  | `S(w, r) = write`, `COMMIT` fails (busy included) | `w` or `r` (SQLite may fail after its commit point) | `storage_error`; silence if its `ROLLBACK` fails | `Q(commit)` |
  | `S(w, r) = write`, `COMMIT` ok, `B` fails | `r` | `storage_error` | `Q(barrier)` |
  | `S(w, r) = write`, `COMMIT` ok, `B` ok (H15) | `r` | `receipt(r)`, signed under the permit | `Healthy` |

  `B` is the durability barrier: open the directory of the file SQLite opened (canonical path),
  `fsync` it, check the result. The mutex is held from the health check to the end of Sign, so
  `H` cannot change inside one step. AuthorizeReceipt's own check is then reached only with
  `H = Healthy`. A QUERY for `k` maps `(w, H)` as follows:
  - `H = Q(·)`: silence, checked before any database access (R1c review I4). Before the fix a
    read on the faulted storage could roll back a hot journal.
  - The connection is not in autocommit (H14's failed `ROLLBACK` left a transaction open):
    silence, and `H' = Q(query_in_transaction)`.
  - A database error, or a row outside the parity domain: silence (H16), with `H` unchanged.
  - Otherwise: `receipt(w ?: (0, 0, −1, −1, "Nil", ""))`, signed under the permit, with `H`
    unchanged.

  A failed `ROLLBACK` while an armed transaction is dropped also gives `Q(rollback)`. A poisoned
  mutex gives `Q(poisoned)`, in test builds only. At open, a synchronous readback that errs or
  is not `3` gives `Q(readback)`, and a failed startup `B` gives `Q(startup_barrier)`. Each
  transition attempts the marker and prints the line. The two at open then exit 3; at run time
  the process keeps running. The trigger rule (spec §12.3, controller ruling, pending owner
  confirmation): `Q` is entered on exactly (a) a failed durability synchronization (`barrier`,
  `startup_barrier`) or (b) an uncertain storage outcome (`commit`, `rollback`,
  `query_in_transaction`, `readback`, `poisoned`). The rows that stay `Healthy` (H10, and H14
  with no transaction left open) have a certain outcome, because nothing was committed. The
  reference has no `H` and no `B`.
  Its rows are the same with `H` dropped and `B` always "ok", and its `COMMIT` runs at
  `synchronous=FULL`. Every row that gives a receipt runs the normative sequence, now (write) or
  with its first two steps earlier (replay, QUERY). That is R's content at the level of the code
  (Argued; R_crash Measured).
- **The two quarantine invariants (spec §12.3).** For a witness `w` and times `t ≤ t′`:
  - **Q-STABLE:** `Quarantined(w, t) ⟹ Quarantined(w, t′)`. No transition leaves `Quarantined`
    within the process: no later sync, commit or replay clears it. A restart is refused while
    the marker is present.
  - **Q-NOSIGN:** `Quarantined(w, t) ⟹ ¬∃` a signature by `w` computed at `t′`. The transition
    to `Quarantined` takes the store mutex, and every signature is computed under a
    `SigningPermit` that holds the same mutex from its `Healthy` check to the end of Sign. So no
    signature begins at or after the transition. A receipt signed before it attests a state
    whose durability was already established, and it may still be transmitted afterwards
    (spec §12.3).

  Status:
  - **Proved at the level of `S_Q`** (R1c, Q-STABLE and Q-NOSIGN, with Q-NOWRITE: a quarantined
    ADVANCE runs no statement).
  - **Argued at the code** (`store.rs`, `server.rs`).
  - **Measured** by Q1 to Q8 (Q6 as Q6a to Q6d) in the crash suite, and by the planted faults
    `quarantine_bypass` and the six signing-race faults, 16 of 16 caught on `aca351e` (evidence
    README §13).
  - Residual: a release and re-lock of the mutex with no barrier point inside the window has
    no deterministic test (spec §12.7).

  Neither invariant says anything across a restart. Restart authorization (RA) rests on DG-Q
  and is **Open** (R1c §4.4).
- **The framing function (spec 4.2).** A connection's plaintext arrives as TLS records
  `ρ₁, ρ₂, …`. The reader's chunks are `c = min(4096, what is left of the current record)` at a
  time: a record of `n` bytes gives `⌈n / 4096⌉` chunks of 4,096 bytes and one remainder (a
  10,001-byte record gives 4096, 4096, 1809). Records with no application data are consumed and
  reading continues. The frame is `F = c₁ ⋯ cᵢ` for the first `i` with
  - `cᵢ` ends in `\n` (a newline ends the frame only at a chunk end: the end of a record, or a
    4,096-byte boundary inside one, offsets 4095, 8191, …), or
  - `|c₁ ⋯ cᵢ| ≥ 65,536` (so `|F| ≤ 65,535 + 4,096`), or
  - the next read is EOF.

  Bytes after the chunk that ends the frame are never read. A newline anywhere else stays in the
  frame, and `json.loads` then fails with "Extra data": silence. EOF after `close_notify`: the
  frame is processed and answered. EOF by a bare FIN (ragged): the frame is processed (an
  ADVANCE commits) and the reply is withheld. **Deadlines:** the handshake has one 2 s deadline
  over all its raw reads; each logical `recv` (one chunk) has its own 2 s deadline over the raw
  reads it needs; each send has its own 2 s. So a client sending one whole record every 1.5 s is
  answered (F8), and one record sent in four pieces 0.9 s apart times out at 2 s (F9).
- **The serializability check (spec 8.6; `verification/witness_m2/history.py`).** A burst is
  requests `q₁ … qₙ` (`n ≤ 8`) sent over simultaneous connections, with observed outcomes
  `o₁ … oₙ` and the final rows `D_fin`, from prior rows `D₀`. The history is **admissible** iff
  `∃ π ∈ Sym(n)` such that, with `D⁰ = D₀` and `(Dʲ, ôⱼ) = step(Dʲ⁻¹, q_{π(j)})` by `S` (and QUERY
  reading `Dʲ⁻¹`), `ô_j = o_{π(j)}` for every `j` and `Dⁿ = D_fin`. The checker tries every `π`
  (at most 8! = 40,320), so it is exact for this definition; silence is never explained. It is
  tested on its own, including a non-admissible history that it must reject. It also checks the
  local invariant `¬(Accepted(x) ∧ Accepted(y))` for `x ≠ y` at one `(k, h, seq)`, over receipts
  with a non-empty digest (the nothing-state's empty digest backs nothing; CI-0). This is local to
  one witness, not end-to-end safety. A Rust outcome class the reference's sample of runs did not
  show is accepted only if the history is admissible, the local invariant holds and every receipt
  names a committed state (spec 4.4, scheduling nondeterminism).
- **Parity accounting (spec 9).** Every compared case is exact, accepted (a spec 4.4 row, with
  `O_semantic` equal: authorization, decision, durable state and signed evidence; only
  `O_transport` may differ: delivered bytes, alerts, termination) or unexpected:
  `N_total = N_exact + N_accepted + N_unexpected`, and every gate requires `N_unexpected = 0`.
- **Evidence (Measured, 2026-11-29, commit `fd9d860` on a clean worktree; the logs and the
  gate table are in `probes/witness-m2/README.md`).** Written N_total = N_exact + N_accepted +
  N_unexpected, under CPython 3.13.18 with OpenSSL 3.5.9, then CPython 3.12.3 with OpenSSL 3.0.13:

  | What it checks | Suite | OpenSSL 3.5.9 | OpenSSL 3.0.13 |
  |---|---|---|---|
  | framing function and authentication (F1 to F74, A1 to A14) | wire | 88 = 44 + 44 + 0 | 88 = 39 + 49 + 0 |
  | R_crash and the transaction under cuts (C1 to C11, C3.n, C5.n), storage faults S1 to S7, the sync audit | crash | 75 = 75 + 0 + 0 | 75 = 75 + 0 + 0 |
  | the transaction across implementations (spec 8.5) | interop | 55 = 53 + 2 + 0 | 55 = 53 + 2 + 0 |
  | the serializability check, five burst kinds of 140 and one burst of 32 | concurrency | 701 = 631 + 70 + 0 | 701 = 631 + 70 + 0 |
  | the client's acceptance (T-ACC) and the H-rows (T-PAR: 69 hand-written, 2,000 mutated, 1,660 captured steps) | acceptance and parity | every reply byte-equal | every reply byte-equal |

  The accepted cases are the rows of spec 4.4 (ragged EOF, segmentation, malformed-record
  alerts, alert descriptions, leaf policy, invalid configs, durability, scheduling
  nondeterminism); the concurrency split varies from run to run. Nine planted faults are each
  caught at their intended violation (9 of 9), and M1's suite is unchanged and passes (7 of 7
  mutants, 0 disagreements on 205,174 extended-run steps).
- **M2.1 evidence (Measured, 2026-11-29; per-task logs, not yet the full rerun on one tree,
  which is M2.1-08; `probes/witness-m2/README.md` §13).**
  - Crash suite on `aca351e` (`m2_1_t4fix_suite_test_witness_m2_crash.out`): `Ran 95 tests`,
    `OK`, Q1 to Q8 with Q6a to Q6d each `ok`. Its T9
    parity is `N_total=75 N_exact=68 N_accepted=7 N_unexpected=0` (the 7 S cases under spec
    §4.4 "Durability quarantine"; it was 75 = 75 + 0 + 0 before D2, on `fd9d860`).
  - Planted faults: 16 of 16 on `aca351e`. M1: 7 of 7.
  - R16, the real-time criterion: enforced. Every observed burst class is linearizable. Of the
    classes accepted earlier, 39 of 57 (33 of 49 under python3.12) recurred, and the other 18
    (16) are untested under the criterion. It binds in 31 to 83 of 140 bursts per kind.
  - The reference recordings are byte-identical to `f1a3329`.

- **Not established here.** No part of R, the transaction or the framing function is Proved;
  R_power is not measured at all (no power-loss test); restart authorization (RA) rests on the
  deployment gate DG-Q and is Open, and a local marker is not proof of recovery; agreement is over the tested client
  behaviour, the two OpenSSL builds (3.5.9 and 3.0.13), Linux and the configurations recorded,
  not over every network environment; the anchored witness, signature-verification policy (M3)
  and hardware anchoring (M5) are out of scope; production is NO-GO and O5.1 is on hold.

---

## 6. Availability under correlated failures (Measured, exact; TAR §2)

**6.1 Predicates.**

```
live_product(D)   ⟺ |W \ D| ≥ 3 ∧ |E \ D| ≥ 3              live_flat(D)   ⟺ 8 − |D| ≥ 6
unsafe_product(B) ⟺ |B ∩ W| ≥ 2 ∧ |B ∩ E| ≥ 2             unsafe_flat(B) ⟺ |B| ≥ 4
```

**6.2 Models.** Every one of the 2⁸ fault sets is enumerated with its probability.
- **Independent:** `P(D) = p^{|D|} (1 − p)^{8 − |D|}`.
- **Group shock** with groups `g` (the two axes, or two mixed regions of 2 + 2): each group is
  hit with probability `q`, and a validator in a hit group fails with probability
  `1 − (1 − p)(1 − c)`. This is summed over the `2^{|g|}` hit patterns.
- **Beta-Binomial per axis:** `P(K = k) = C(4, k) B(k + a, 4 − k + b)/B(a, b)`, with
  `a + b = (1 − ρ)/ρ` and `a/(a + b) = p`. Its mean is `4p` and its variance is
  `4p(1 − p)(1 + 3ρ)`, both tested.

**6.3 Closed forms used as tests.**
- Independent: `P(live_product) = A(p)²` with `A(p) = (1 − p)⁴ + 4p(1 − p)³`, and
  `P(unsafe_product) = (1 − A(p))²`.
- Axis shock with `c = 1`: `P(live_product) = ((1 − q) A(p))²`.

**6.4 Results at p = 0.01.**
- Product vs flat stall probability:
  - independent: 1.2e-3 against 5.4e-5 (about 22×);
  - Beta-Binomial, ρ = 0.3: 1.9e-2 against 6.8e-3.
- Product vs flat unsafe probability:
  - independent: 3.5e-7 against 6.8e-7 (about 2×);
  - axis shock, q = 0.01: 1.1e-4 against 2.0e-2 (about 180×);
  - region shock: equal.
- The product rule pays only if each axis is an independent trust domain.

**6.5 Repair-aware availability (O13, research A1; `verification/availability_ctmc.py`,
tests `verification/test_availability_ctmc.py`).** This is **structural** availability: crash
and repair only. A crashed validator is silent, not a double-signer, so nothing below is a
probability of Byzantine behaviour or of a conflicting commit, and crash rates are not
compromise rates. Three witnesses *up* is also not three witnesses *backing the same
authenticated target*: the exact-target waits of §5.5 are outside this model.

*Components and predicate.* Twelve components in three groups of four: Warp `W`, Weft `E`, and
the witnesses `F`, shared by all validators. `D` is the set of failed components. The fence is
live for a validator when at least 3 of the 4 shared witnesses are up; since they are shared,
that is one condition for the whole system:

```
live(D) ⟺ |W ∖ D| ≥ 3 ∧ |E ∖ D| ≥ 3 ∧ |F ∖ D| ≥ 3        (live_product(D) and the fence term)
```

*Generator.* A continuous-time Markov chain on the 2¹² = 4,096 sets `D`. A component `i` in
group `a` has failure rate `λ_a` and repair rate `μ_a`, and each named shock set `G` has rate
`γ_G`:

```
Q[D, D ∪ {i}] = λ_a   (i ∉ D)        Q[D, D ∖ {i}] = μ_a   (i ∈ D)
Q[D, D ∪ G]  += γ_G   (G ⊄ D; a shock inside D is a self-loop and adds nothing)
Q[D, D]       = −Σ_{D' ≠ D} Q[D, D']            solve π Q = 0, π · 1 = 1
```

The shock sets supplied are a whole axis, the whole witness set, all twelve, symmetric families
(every Warp + Weft pair, every Warp + Weft + witness triple), and parameterised lists of
asymmetric sites: Warp + Weft pairs `(w_i, e_i)` and validator + witness sites
`(w_i, e_i, f_i)` (the common cause between validators and witnesses that O13 asks for). With
all `μ_a > 0` the chain is irreducible (every state repairs to `∅`), so `π` is unique.

*Lemma 6.5.1 (strong lumpability; Proved).* Let every shock be a *symmetric family*
`S(c_W, c_E, c_F; γ)`: every set with exactly `c_a` members of group `a`, each at rate `γ` (a
whole group or a union of whole groups is the family with each `c_a ∈ {0, 4}`). Then the
partition of the 4,096 states by `k(D) = (|D ∩ W|, |D ∩ E|, |D ∩ F|)` (125 blocks) is strongly
lumpable, `live` depends only on `k`, and the lumped stationary law is `π̂(k) = Σ_{k(D) = k} π(D)`.
*Proof.* Let `Σ = S₄ × S₄ × S₄` permute components within each group. Rates are equal within a
group and each family is mapped onto itself by every `σ ∈ Σ`, so `Q[σD, σD'] = Q[D, D']`. The
`Σ`-orbits of subsets are exactly the blocks `k`. If `k(D₂) = k(D₁)`, then `D₂ = σD₁` for some
`σ`, and for any block `K'` (which `σ` maps onto itself)
`Σ_{D' ∈ K'} Q[D₂, D'] = Σ_{D' ∈ K'} Q[σD₁, σ(σ⁻¹D')] = Σ_{D'' ∈ K'} Q[D₁, D'']`. That is
Dynkin's condition for strong lumpability, so `k(X_t)` is a Markov chain with these block rates;
it is irreducible, so its unique stationary law is the image of `π`. ∎ The block rates are
`(4 − k_a)λ_a` to `k + e_a`, `k_a μ_a` to `k − e_a`, and for a family
`γ ∏_a C(k_a, j_a) C(4 − k_a, c_a − j_a)` to `(k_a + c_a − j_a)_a` (`j_a` of the `c_a` chosen
already failed), the target `k` itself excluded. `check_lumpable` verifies the condition exactly
on the 4,096-state generator; the site lists `(w_i, e_i)` fail it (from `{w1, e1}` and from
`{w1, e2}`, both in block (1, 1, 0), the pair shocks lead to different blocks), so they are
solved on the full chain.

*Lemma 6.5.2 (independent closed form; Proved).* Without shocks `Q` is the Kronecker sum of
twelve two-state generators, so `π(D) = ∏_{i ∈ D} (1 − u_i) ∏_{i ∉ D} u_i` with
`u_a = μ_a/(λ_a + μ_a)`, and

```
A_a = u_a⁴ + 4u_a³(1 − u_a) = 4u_a³ − 3u_a⁴          A_system = A_W · A_E · A_F
```

This is the static fence term of §9 with `p = 1 − u`: for independent components the static
model is exactly the steady state, so repair times add nothing to `A` there. They add the
outage frequency `Σ_{live k, not live k'} π̂(k) Q̂[k, k']` and the mean outage duration
`(1 − A)/frequency`, and they are needed as soon as failures are correlated.

*Lemma 6.5.3 (monotone in γ; Proved).* For `γ ≤ γ'` on the same shock set, `A(γ') ≤ A(γ)`.
*Proof (coupling).* Drive both chains with the same Poisson clocks for each failure, repair and
shock, plus an extra clock of rate `γ' − γ` for the shock seen only by the second chain. Each
event maps `D ⊆ D'` to sets still ordered (`D ∪ {i} ⊆ D' ∪ {i}`, `D ∖ {i} ⊆ D' ∖ {i}`,
`D ∪ G ⊆ D' ∪ G`, `D ⊆ D' ∪ G`), so from `D₀ = D₀'` the second chain's failed set always
contains the first's. `live` is decreasing in `D`, so `P(live)` at every time, and hence in
steady state, is no larger in the second chain. ∎ The tests show strict decrease (Measured).

*Lemma 6.5.4 (one group with a whole-group shock; Proved).* For one group with rates `λ, μ` and
a shock failing all four at rate `γ`, the cut between `{0..k}` and `{k+1..4}` failed gives
`π_k (4 − k)λ + γ(π_0 + … + π_k) = π_{k+1}(k + 1)μ`, `k = 0..3`. The test compares
`π_0 + π_1` from this recursion with the 125-state exact solution (equal as rationals), and checks
that a witness-set shock leaves `A_W · A_E` unchanged.

*Solvers.*
- Exact: Grassmann–Taksar–Heyman state reduction in `fractions.Fraction` on the 125-state lumped
  chain (no subtractions, so every intermediate is non-negative and the result is exact; about
  1 s per solve).
- Numerical: Gauss–Seidel on the 4,096-state chain in floats from a uniform start, normalised
  each sweep. A solution is returned only when `‖πQ‖∞ ≤ 10⁻¹⁴ · q_max` (`q_max` the largest exit
  rate); otherwise `ResidualError` (tested with too few sweeps and with a threshold below float
  precision). About 0.5 s per solve, 20 to 40 sweeps.

*Checks (Measured, `test_availability_ctmc.py`, 22 tests).*
- At `u = 0.99` the exact lumped solution reproduces, as rationals equal to the closed form:
  `A_axis = 0.99940797` (= 99940797/10⁸), `A² = 0.9988162904995209`,
  `A³ = 0.9982249612910564`, and `(1 − A³) · 8760 h = 15.549339090345335 h`.
- With different rates per group, the exact lumped `A_system` equals `A_W A_E A_F` exactly, and
  `π̂` equals the product of binomials exactly (product form); the full numerical chain
  factorises per component to 10⁻¹²; a shock on all twelve breaks the factorisation.
- Full chain against closed form, independent, MTTF 990 h, MTTR 10 h: `|Δ A| = 1.0e-15`,
  residual `3.9e-15` (`q_max = 1.2 h⁻¹`, 20 sweeps).
- Full chain against the exact lumped chain with symmetric shocks (Warp axis 1/5000 h⁻¹,
  witness set 1/3000 h⁻¹, every Warp + Weft pair 1/40000 h⁻¹): largest block difference
  `1.6e-15`, residual `1.1e-16`, `A = 0.9921424233019283` exact.
- Every generator row sums to 0 (exact); off-diagonal rates are positive.

*Results (Measured). Illustrative parameters, not an SLA:* every component MTTF 990 h and MTTR
10 h (`u = 0.99`); `γ` per shock set, per hour. Each family member has rate `γ`, so "every
Warp + Weft pair" has total rate `16γ`, the site lists `4γ`.

| Shock (rate γ per set) | γ (h⁻¹) | Method | A_system | Down h/yr | Outages/yr | Mean outage |
|---|---|---|---|---|---|---|
| none | — | exact | 0.998224961291 | 15.549 | 3.087 | 5.04 h |
| whole Warp axis | 10⁻⁴ | exact | 0.997126421382 | 25.17 | 3.982 | 6.32 h |
| whole Warp axis | 10⁻³ | exact | 0.987314668019 | 111.1 | 11.94 | 9.31 h |
| whole witness set | 10⁻⁴ / 10⁻³ | exact | same as Warp axis (equal rates per group) | | | |
| all twelve | 10⁻⁴ | exact | 0.996545807601 | 30.26 | 4.003 | 7.56 h |
| all twelve | 10⁻³ | exact | 0.981583677996 | 161.3 | 12.11 | 13.3 h |
| every Warp + Weft pair (16) | 10⁻⁴ | exact | 0.997160216888 | 24.88 | 4.881 | 5.10 h |
| every Warp + Weft pair (16) | 10⁻³ | exact | 0.976009982716 | 210.2 | 37.14 | 5.66 h |
| sites `(w_i, e_i)` (4) | 10⁻⁴ | numerical, residual 1.7e-18 | 0.997987208334 | 17.63 | | |
| sites `(w_i, e_i)` (4) | 10⁻³ | numerical, residual 2.9e-15 | 0.995054870482 | 43.32 | | |
| sites `(w_i, e_i, f_i)` (4) | 10⁻⁴ | numerical, residual 7.5e-17 | 0.997872548667 | 18.64 | | |
| sites `(w_i, e_i, f_i)` (4) | 10⁻³ | numerical, residual 5.7e-16 | 0.993666642080 | 55.48 | | |

At the same total pair-shock rate (4 site pairs at `γ` against all 16 pairs at `γ/4`), the site
placement is slightly *better*: 0.9950548705 against 0.9950212212 at `γ = 10⁻³` (repeated hits
on the same pair add nothing). Concentrating a fixed shock rate on fewer sets is therefore not
assumed to hurt; it is measured case by case. `python3 -I verification/availability_ctmc.py`
prints the table.

*The three-state component model (interface only; not solved).* `three_state_interface()`
describes components in {HonestUp, Down, Compromised}: 3¹² = 531,441 states, or, lumped as in
Lemma 6.5.1 when compromise rates are also symmetric within groups, the composition
`(h, d, c)` with `h + d + c = 4` per group, 15 per group and 15³ = 3,375 in all.
`solve_three_state` raises `NotImplementedError`. If it is solved, `P(|B_W| ≥ 2 ∧ |B_E| ≥ 2)`
is the probability of exceeding the one-round product threshold (§2.2) under the modelled
distribution, not the probability of a conflicting commit; the compromise rates need their own
evidence.

**6.6 Storage-fault quarantine and correlated storage faults (O13, owner ruling 2026-11-29;
`availability_ctmc.py` section "Witness fence with storage-fault quarantine", tests
`test_availability_ctmc.py` classes `Fence*`).** This extends the fence term of §6.5 with the
witness state of the M2 spec §12.3. **Every rate here is a model parameter, not a measured
value.** No storage-fault, operator-recovery or common-cause rate has been measured for any
deployment.

*Per-witness states.* Each of the 4 witnesses is in one of four states:
- `U`: up and healthy.
- `D`: crashed. It restarts by itself at rate `μ` (crash at `λ`).
- `Q`: quarantined after an *observed* storage fault, at rate `θ` independently or through a shock
  (below). The witness is reachable but emits no authoritative evidence (spec §12.3). Only
  operator recovery takes it out, at rate `μ_q`; automatic restart never does (the marker and
  DG-Q). A crash while quarantined is not modelled separately: the process stays out until the
  operator acts.
- `B`: in `B_eff = B_Byzantine ∪ B_forgetful` (spec §5). This state is optional. It is entered at
  `β`, left at `μ_b`, and also reached from `Q` at `q_leak`, which models a quarantined witness
  restarted without recovery (DG-Q not enforced). With `β = q_leak = 0` and no shock targeting
  `B` it is unreachable.

The predicates, with `#X(s)` the number of witnesses in state `X`:

```
available(s)        ⟺ #U(s) ≥ 3            (D, Q and B all count against the threshold)
budget_exceeded(s)  ⟺ #B(s) ≥ 2  (|B_eff| > 1, the fence's intersection bound, spec §5)
```

Quarantine counts as unavailable and never as unsafe: `Q` is not in `B_eff`. Counting `B` as
unavailable is the conservative choice for liveness, since a Byzantine witness may withhold.

*Correlated storage faults.* A storage class `C` is a set of witnesses that share storage. The
shock `S(C, λ_c)` fires at rate `λ_c`, and in **one** event every member of `C` that is in `U` moves
to `Q`, so `k = #U(C)` witnesses are quarantined at once. A shock that moves nobody is a
self-loop. A `D` member is not hit, because quarantine is entered on an observed fault and a
stopped process observes none. This is **Argued**, and it understates a persistent fault: that
member's startup barrier would quarantine it on restart. The code supports `hits = ("U", "D")`.
Its effect at `λ_c = 10⁻⁴` is small (Measured, exact): extra downtime of +0.15 h/yr for `shared`
at 24 h (A 0.996407691017 → 0.996390803401), +0.18 h/yr for `split` at 24 h, and +0.60 h/yr for
`shared` at 72 h. `T` is unchanged: Lemma 6.6.3 covers both choices, and a test checks this.
Layouts:
- `shared`: one class of all 4, total shock rate `L = λ_c`.
- `split`: classes `{f1, f2}` and `{f3, f4}`, each at `λ_c`, so `L = 2λ_c`.
- `singletons`: a check case. A shock on a class of one is an independent fault.

A shock with target `B` (a silent loss of acknowledged state, for example correlated power loss
under a lying `fsync`) is also supported.

*Generator.* The full chain has the states `s ∈ {U, D, Q, B}⁴` reachable from `UUUU`: 81 without
`B`, 256 with it.

```
Q[s, s(i: U→D)] = λ    Q[s, s(i: D→U)] = μ     Q[s, s(i: U→Q)] = θ    Q[s, s(i: Q→U)] = μ_q
Q[s, s(i: U→B)] = β    Q[s, s(i: B→U)] = μ_b   Q[s, s(i: Q→B)] = q_leak
Q[s, s(C: U→Q)] += λ_c   for each class C whose shock moves someone
```

Coinciding transitions add. From `DUUU` in `split`, the `{f1, f2}` shock and `f2`'s own fault both
lead to `DQUU`, at rate `λ_c + θ`. All repair rates are positive, so every reachable state returns
to `UUUU`: the chain is irreducible on its reachable set and `π` is unique.

*Lemma 6.6.1 (lumpability; Proved, checked exactly).* Take the classes to be the coarsest
partition in which every shock's member set is a union of blocks. The partition of full states
by per-class counts `(u, d, q, b)` is then strongly lumpable. The count is 15 lumped states for
`shared` without `B`, 36 for `split`, and 35 and 100 with `B`. *Proof.* The proof of Lemma 6.5.1
carries over. Permutations within each class preserve every rate and map every shock onto
itself, and the orbits are the blocks. ∎ `check_fence_lumpable` verifies Dynkin's condition
exactly on the full generator. Two further exact checks:
- Without `B`, the lumped GTH law equals the aggregated 81-state GTH law.
- With `B` (256 states; exact GTH is too slow), the lifted lumped law, uniform within blocks as
  the symmetry requires, satisfies `πQ = 0` exactly on the full generator. The lifted law of a
  mutant chain fails that check.

*Lemma 6.6.2 (independent witnesses; Proved).* With no shock and no `B`, each witness is an
independent chain on `{U, D, Q}`, and `Q` is the Kronecker sum of these chains. Local balance
gives

```
p_U = 1/z,   p_D = (λ/μ)/z,   p_Q = (θ/μ_q)/z,   z = 1 + λ/μ + θ/μ_q
A_fence = 4 p_U³ − 3 p_U⁴                         (§6.5's axis formula with u = p_U)
```

With `θ = 0` this is exactly the fence term `A_F` of the 125-state A1 chain (tested:
0.99940797 at `u = 0.99`). If the witness chain shares no transition with the validators,
`A_system = A_W A_E A_fence`, again by the Kronecker sum. The A1 site shocks `(w_i, e_i, f_i)`
have not been combined with quarantine (Open).

*Unavailability, attributed.* `U = 1 − A`. Two decompositions are used.

```
exclusive:     U = U_crash_only + U_quarantine_only + U_mixed
               U_crash_only      = P(#U ≤ 2, every non-Up witness in D)
               U_quarantine_only = P(#U ≤ 2, every non-Up witness in Q)
proportional:  share_X = Σ_{#U(s) ≤ 2} π(s) · #X(s)/(4 − #U(s)),   frac_X = share_X / U,
               frac_D + frac_Q + frac_B = 1
```

The proportional attribution is a convention, not a causal identity. *Proved* (independent
case): given `#U = u`, the non-Up witnesses are independently `Q` with probability
`p_Q/(p_D + p_Q)`. Hence

```
frac_Q = (θ/μ_q) / (λ/μ + θ/μ_q)
U_crash_only = Σ_{k=2}^{4} C(4, k) p_D^k p_U^{4−k}
U_quarantine_only = Σ_{k=2}^{4} C(4, k) p_Q^k p_U^{4−k}
```

These hold exactly in the tests. With shocks and `λ > 0`, `A` and `frac_Q` have no closed form
(only `λ = 0` does, Lemma 6.6.4). Their formula is then the definitional sum above over the
exact lumped `π̂`, solved as rationals by GTH, and that solve is the reference. `T` keeps a closed
form with shocks (Lemma 6.6.3).

*Lemma 6.6.3 (mean time to loss of threshold; Proved).* `T` is the mean time from `UUUU` to the
first state with `#U ≤ 2`, with `B` unreachable before the loss (`β = q_leak = 0`) and every shock
class of at least 2 members, hitting `U` (or `U` and `D`). Then every shock from an available
state loses the threshold:
- from `UUUU` it moves at least 2;
- from a state with one non-Up witness it moves at least one of the remaining Up witnesses.

First-step analysis on `S4`, `S3D` and `S3Q` gives

```
a = 3(λ + θ) + L
T = (1 + 4λ/(μ + a) + 4θ/(μ_q + a)) / (4(λ + θ) + L − 4λμ/(μ + a) − 4θμ_q/(μ_q + a))
```

In the tests this equals the exact hitting time on the lumped and on the full chain, for no shock,
`shared` (`L = λ_c`) and `split` (`L = 2λ_c`). Only `L` enters, so `shared` at `λ_c` and `split` at
`λ_c/2` per class have the same `T` (3875.25 h, below). In the general case `T` comes from the exact
linear system `(−Q_TT) T = 1` over the available states (`fence_mean_time_to_loss`). `T` counts
*any* loss, however brief.

*Lemma 6.6.4 (other closed forms; Proved).*
- `shared` with `λ = 0`: the number quarantined is Lemma 6.5.4's chain with `(θ, μ_q, λ_c)`.
  Tested: equal as rationals to `group_availability_with_total_shock`.
- `split`: the two classes share no transition, so `π̂(k_A, k_B) = π̂_A(k_A) π̂_B(k_B)`. Tested
  exactly. With `λ = 0`, each class is the 3-state cut recursion
  `π₁ = π₀(2θ + λ_c)/μ_q` and `π₂ = (π₁θ + λ_c(π₀ + π₁))/(2μ_q)`, and
  `A = π₀^A(π₀^B + π₁^B) + π₁^A π₀^B`. Tested exactly.
- `singletons` at `λ_c` is the same chain as independent faults at `θ + λ_c`. Tested exactly,
  for both `A` and `T`.

*Limiting cases.*
- `λ_c → 0` recovers the independent model. At `λ_c = 0` the result is exact equality (Proved).
  `π` is a rational function of the rates, by the Markov chain tree theorem, on a reachable set
  that does not change while `θ > 0`, so it is continuous at `λ_c = 0` (Proved). Measured: the
  gap `A(0) − A(λ_c)` is positive and decreasing for `λ_c = 10⁻⁵ … 10⁻⁸`, and `gap/λ_c` settles to
  within 1 %. `T` is within 10⁻³ of `T(λ_c = 0)` at `λ_c = 10⁻⁹`.
- `μ_q → ∞` recovers the model without quarantine, for **availability**. `A → 4u³ − 3u⁴` with
  `u = μ/(λ + μ)`. Measured for `μ_q = 10² … 10⁶`, without shocks, `shared` and `split`: the gap is
  positive and decreasing, and `gap · μ_q` settles to within 1 %, so the gap is `Θ(1/μ_q)`. This is
  Measured, not Proved.
- `T` does **not** return to the crash-only value as `μ_q → ∞`, because a shock, or a fault
  while another witness is down, still drops the count below 3, if only for a vanishing time.
  The limit is Lemma 6.6.3 with the `μ_q` terms taken to their limit:
  `T_∞ = (1 + 4λ/(μ + a))/(4λ + L − 4λμ/(μ + a))`. Measured to 10⁻⁶ at `μ_q = 10⁹`. A mean time to
  a loss *lasting longer than τ* would be the operational quantity; it is Open.
- Monotonicity: `A` decreases in `λ_c` and increases in `μ_q`. This is Measured on a grid only.
  The coupling of Lemma 6.5.3 does not carry over, because `D` and `Q` repair at different
  rates.

*Safety budget (Proved under the stated model; the conditions below are Argued).*
- `budget_exceeded` never counts `Q`. This is checked on all 256 states: `QQQQ` is unavailable
  and not over budget.
- With `β = q_leak = 0` and no shock targeting `B`, the `B` states are unreachable, so
  `P(|B_eff| ≥ 2) = 0` exactly for every `θ`, `λ_c` and `μ_q`, while `U > 0`.
- "Quarantine is never unsafe" therefore holds in the chain by construction. In a deployment it
  rests on three conditions that the model assumes and does not establish:
  1. **DG-Q.** No quarantined witness is restarted without operator recovery. With
     `q_leak > 0`, quarantine feeds `B_eff` and `P(|B_eff| ≥ 2) > 0` (tested).
  2. **Recovery restores state.** Operator recovery returns the witness with its acknowledged
     state intact or reconciled against trusted evidence (`PRAGMA integrity_check` and
     reconciliation, spec §12.3). The model's `Q → U` at `μ_q` assumes this. A recovery that
     returns a witness missing acknowledged state is a `Q → B` route, exactly like `q_leak`. It
     is neither modelled separately nor measured.
  3. **No evidence from `Q`.** "`Q` emits no authoritative evidence" is an axiom of the chain. It
     rests on the §12.3 implementation, which checks health under the store mutex and signs only
     under a `SigningPermit` (M2.1-02, implementation work under review). This model does not
     establish it. Update (2026-11-30): implemented and reviewed (`337ac95` to `aca351e`). It is
     Argued at the code and Measured by Q1 to Q8 and the planted faults (§5.13, the quarantine
     invariants).

*Correlated silent loss of acknowledged state (shock target `B`; review item I1).* An observed
fault ends in quarantine, which costs availability only. A *silent* loss, for example correlated
power loss under a dishonest `fsync` (spec §5: a source of `B_forgetful`), goes to `B` instead.
`fence_budget_stats` gives `P(|B_eff| ≥ 2)`, the steady-state frequency of exceedance events
(transitions from `|B_eff| ≤ 1` to `≥ 2`), and the mean time from `UUUU` to the first exceedance,
all exact on the lumped chain. Parameters: silent-loss shock `λ_B` per class, removal from
`B_eff` at `μ_b`, `θ = β = q_leak = 0`.
- **One event** raises `|B_eff|` by at most the class size. This is checked over every
  transition (`fence_max_b_jump`): 4 for `shared`, 2 for `split`, 1 for `singletons`. On
  singletons no single event takes `|B_eff|` from 0 to 2 (Measured, exact).
- **Singletons, closed form (Proved; reproduced exactly).** The witnesses are independent
  chains on `{U, D, B}`, with `z = 1 + λ/μ + λ_B/μ_b`, `p_U = 1/z` and `p_B = (λ_B/μ_b)/z`.
  An exceedance needs one witness in `B` and a second `U → B`:

  ```
  freq_singletons = 12 λ_B p_B p_U (1 − p_B)²   ≈ 12 λ_B² u²/μ_b   (second order in λ_B)
  P(|B_eff| ≥ 2)  = 1 − (1 − p_B)⁴ − 4 p_B (1 − p_B)³
  ```

- **Shared classes, first order (Argued; Measured to 10⁻⁴ at `λ_B = 10⁻⁸`).** As `λ_B → 0`,
  `freq/λ_B → Σ_C P₀(#U(C) ≥ 2)`, with `P₀` the crash-only law and `u = μ/(λ + μ)`. That is `2u²`
  for `split` and `1 − (1−u)⁴ − 4u(1−u)³` for `shared`. Every class shock that finds 2 Up
  members exceeds the budget at once.
- **Numbers (Measured, exact; illustrative rates, not measured: `λ_B = 10⁻⁵` h⁻¹ per class,
  `1/μ_b = 72` h, crash as above).** They agree with the review's independent recomputation.

  | Layout | P(\|B_eff\| ≥ 2) | Exceedance events/yr | Mean time to first (from all Up) | Largest one-event jump |
  |---|---|---|---|---|
  | shared (4) | 7.72e-4 | 0.0875 | 11.4 yr | 4 |
  | split (2 + 2) | 7.06e-4 | 0.172 | 5.82 yr | 2 |
  | singletons | 3.04e-6 | 7.40e-4 | 1355 yr | 1 |

  Sharing a storage or power domain turns budget exceedance from a second-order event into a
  first-order one: about 120× (`shared`) and 230× (`split`) the singleton rate at these
  parameters.
- **Deployment constraint (Argued from the above; owner decision, O16).** No two witnesses
  may share a power or storage failure domain in which acknowledged state can be lost silently,
  unless that domain has passed the physical power-loss qualification of spec §5. A shared
  storage class is acceptable for availability only if every fault in it is *observed*, ending in
  quarantine, never silent.

*Negative controls (Measured).* Three planted errors are each caught.
- `shock_per_member` counts a common cause as one event per member. It breaks lumpability
  against the full chain, `T ≠` Lemma 6.6.3 and `π̂` changes.
- `quarantine_auto_restart` takes `Q → U` at `μ`. It breaks lumpability and `A ≠` Lemma 6.6.2.
- `quarantine_in_budget` counts `Q` in `B_eff`. It makes `P(|B_eff| ≥ 2) > 0` where it must be 0.

An unknown mutant name is refused. An independent review planted 10 further mutants, each
applied consistently to both chains so that the lumpability check alone cannot see it, and the
`Fence` tests caught all 10.

*Test provenance (disclosure).* Commit `bc52858`'s message says "24 new tests written first". The
correct figure is **23**: the RED run was 45 tests with 23 errors, the 22 A1 tests passing.
`test_residual_check_rejects_a_wrong_law` was written together with `fence_full_residual_exact`
and `fence_lift` and was **never observed failing**. Its message calls it RED, and that is
wrong. The review's per-member mutant, applied to both chains, is caught by this test, so it is
not vacuous. In the follow-up commit:
- the five `FenceSilentLossTest` and `FenceMttfGuardTest` tests were RED first (51 run, 5
  errors);
- the 35-state assertion added to `test_sizes` passed when added, as a coverage assertion,
  not a RED test.

*Results (Measured: exact lumped solutions; the parameters are illustrative assumptions, not an
SLA).* Crash MTTF 990 h and restart 10 h as in §6.5; an observed storage fault once per
8,760 h per witness (`θ = 1/8760 h⁻¹`); operator recovery `1/μ_q` of 24 h or 72 h, per witness and
in parallel; `λ_c` per class per hour; `β = q_leak = 0`. `python3 -I verification/availability_ctmc.py`
prints the table.

| Case | 1/μ_q | A_fence (threshold 3) | Down h/yr | T (h) | Losses/yr | Mean loss | frac_Q | Q-only / D-only share of U |
|---|---|---|---|---|---|---|---|---|
| no quarantine (`θ = 0`) | — | 0.999407970000 | 5.186 | 8745 | 1.03 | 5.03 h | 0 | 0 / 1 |
| independent | 24 h | 0.999051843041 | 8.306 | 6320 | 1.44 | 5.76 h | 0.2134 (= 99/464) | 0.045 / 0.618 |
| shared, `λ_c = 10⁻⁵` | 24 h | 0.998786989582 | 10.63 | 5945 | 1.54 | 6.92 h | 0.3815 | 0.245 / 0.483 |
| shared, `λ_c = 10⁻⁴` | 24 h | 0.996407691017 | 31.47 | 3875 | 2.38 | 13.3 h | 0.7803 | 0.718 / 0.162 |
| shared, `λ_c = 10⁻³` | 24 h | 0.973041657104 | 236.2 | 865 | 10.5 | 22.4 h | 0.9569 | 0.928 / 0.021 |
| split, `λ_c = 10⁻⁵` per class | 24 h | 0.998798665119 | 10.52 | 5612 | 1.63 | 6.46 h | 0.3719 | 0.230 / 0.487 |
| split, `λ_c = 10⁻⁴` per class | 24 h | 0.996519845950 | 30.49 | 2794 | 3.31 | 9.21 h | 0.7607 | 0.684 / 0.167 |
| split, `λ_c = 10⁻³` per class | 24 h | 0.973733814002 | 230.1 | 464 | 19.7 | 11.7 h | 0.9403 | 0.895 / 0.021 |
| independent | 72 h | 0.998104299155 | 16.61 | 4820 | 2.01 | 8.25 h | 0.4486 | 0.200 / 0.302 |
| shared, `λ_c = 10⁻⁴` | 72 h | 0.990142215350 | 86.35 | 3259 | 3.05 | 28.3 h | 0.8821 | 0.817 / 0.057 |
| split, `λ_c = 10⁻⁴` per class | 72 h | 0.990374342127 | 84.32 | 2461 | 4.10 | 20.6 h | 0.8668 | 0.787 / 0.058 |

At the same total shock rate, `split` is better than `shared` in `A` and equal in `T`. At
`L = 10⁻⁴`, `split` (`λ_c = 5·10⁻⁵` per class) gives `A = 0.997785902213`, against 0.996407691017 for
`shared`, with `T = 3875.25 h` for both. At `L = 10⁻³` the figures are 0.986389696542 against
0.973041657104. At the same rate *per class*, `split` has about the same `A` but more losses of
threshold, each shorter. The split/shared ratio of losses per year is 1.06× at `λ_c = 10⁻⁵`,
1.39× at 10⁻⁴ and 1.87× at 10⁻³ (24 h), and 1.34× at 10⁻⁴ (72 h). It approaches 2 only as the
shock term, which doubles, dominates. Which layout is better therefore depends on how the shock
rate scales with the number of classes, and that is a deployment fact nobody has measured. For
silent loss at equal per-class rate (see the `B` table above), `split` is worse in exceedance
frequency (0.172 against 0.0875 events/yr) and in mean time to the first exceedance (5.82
against 11.4 yr). In `P(|B_eff| ≥ 2)` it is slightly better (7.06e-4 against 7.72e-4). These
numbers are printed by `python3 -I verification/availability_ctmc.py` and are not in a committed
log (`t12_availability_ctmc.out` holds the unit tests only). At equal *total* rate, `shared` at
`λ_B = 2·10⁻⁵` h⁻¹ against `split` at 10⁻⁵ per class, the two are about equal in exceedance
frequency: 0.175 against 0.172 events/yr. 0.175 comes from the shared first-order limit above,
with `u = μ/(λ + μ) = 0.99`: `2·10⁻⁵ · 8760 · (1 − (1−u)⁴ − 4u(1−u)³) ≈ 0.1752`. Measured exactly on the lumped chain with `fence_budget_stats` (computed on
2026-11-30 for this sentence, the same crash rates, not printed by the script): `shared` at
2·10⁻⁵ gives 0.1749 events/yr, `P(|B_eff| ≥ 2) = 1.54e-3` and 5.71 yr to the first exceedance.

The table is a selection of the rows that `python3 -I verification/availability_ctmc.py` prints.
For example, it omits `shared`, `λ_c = 10⁻³`, at 72 h: `A = 0.922315701345`, `T = 832` h, and a
mean loss of 58.9 h, the longest in the run.
Across the table, quarantine accounts for over a third of the unavailability (`frac_Q > 1/3`) from
`λ_c = 10⁻⁵` h⁻¹ per class. From `λ_c = 10⁻⁴` it dominates (`frac_Q > 3/4`), and `1/μ_q` is then the
lever.

*Assumptions not tested (Open unless stated).*
- Holding times are exponential, and operator recovery especially is unlikely to be. Steady-state
  `A` is not insensitive to that here.
- The 4 recoveries after a shared shock run in parallel, each at `μ_q`. One operator recovering
  witnesses one at a time is a different, slower chain, not modelled.
- `λ`, `θ`, `λ_c`, `μ_q`, `β`, `λ_B` and `μ_b` are assumptions.
- Imperfect recovery (`Q → B`: a witness returned by the operator without its acknowledged state)
  is not modelled apart from `q_leak`, and its rate is unknown.
- Three witnesses `U` is still not three witnesses backing one authenticated target (§5.5).
- The `B` rates are not compromise evidence (§6.5's three-state note applies).

---

## 7. Cryptography

**7.1 Ed25519 (RFC 8032).**
- Signatures are deterministic, and verification requires `S < L` (canonical scalar), where
  `L = 2^252 + 27742317777372353535851937790883648493`.
- Two backends give identical bytes (Measured: RFC 8032 tests 1 to 3, 200 derived keys, S + L
  refused): the pure-Python reference, and libcrypto through ctypes (change 31; constant-time
  per OpenSSL's claim).
- **The backends do not agree on every input (Measured, `probes/r3-2026-11-25/r3_checks.py`,
  ledger c063).** Called directly with `R` = identity and `S = 0`, both accept the canonical
  identity public key; OpenSSL (3.0.13 here, 3.5.5 in the independent ruling) also accepts the
  non-canonical encoding `y = 2^255 − 18` and the negative-zero encoding of the identity, which
  the pure-Python code rejects. These are artificial low-order keys, not a forged vote against
  the pinned roster, but acceptance is provider-dependent. O12 holds the strict policy that
  closes it.

**7.2 Digests.**
- SHA-256 with distinct prefixes: `woven.p5.witness.v2|VOTE|`, `|HEIGHT|` and `|REGISTER|`.
- The argument assumes collision resistance and that the prefixes separate the domains.

---

## 8. Statistics used elsewhere

**8.1 A breaker that cannot trip (Proved, RoF §9).** Updating the exponentially weighted
statistics before scoring gives:

```
z² = (1 − α) d² / (v + α d²) ≤ (1 − α)/α
```

So at `α = 0.1` a threshold of 3.0 is unreachable except by rounding.

**8.2 Rule of five and the cap on attempts (Proved and Model-checked, RoF §2, §6, §7).**
- Every stopping rule is a cap.
- A cap applied by each validator on its own count violates Agreement (TLC, 8-state trace).
- A withdrawal must be decided like any value (§4).

---

## 9. Supplied material and its verdicts (not used in the protocol)

- **ROF-5 / MU-5 (2026-11-24):** arithmetic reproduced. Both pasted TLA+ modules are unsound
  as written; corrected models are in `formal/research_rof5_mu5/` (`rof5-mu5-assessment.md`).
- **CPC report, code and Dark flow (2026-11-25):** not consensus protocols in the BFT sense.
  - The headline metrics are hard-coded.
  - Two Dark-flow statements are corrected: `E‖D‖² = N·G`, not O(N/S), and a per-migration
    increment of up to `2 p_max`, not `p_max`.
  - Ledger rows c057 to c061; `cpc-uploads-2026-11-25-assessment.md`. One point of that
    assessment is corrected (Revision 3 review): a destination drawn from the `S − 1` other
    subnets of a uniform source is still uniform; the simulator's defect is that it may skip an
    empty source, so its migrations are not independent uniform pairs.
- **Revision 3 rulings and assessments (2026-11-25):** `r3-uploads-2026-11-25-assessment.md`,
  ledger c062 to c069.
  - Owner's decision O1-32B (exact target) is change 35 (§5.5). The proposed pending-operation
    recovery O1-32C is not promoted: a trace with two witnesses restored to a non-genesis
    recorded state passes all its gates and starts a stale copy (c065).
  - Reproduced: the Dark-flow denominator (35 of 231 quorum-lacking masks have a zero dipole;
    63.64 % of the stall probability at `p = 0.01`, c067), and the CPC gate counts (four states,
    geofence and environment mandatory: 10, 808 and 206 of 1,024; c068). The pair behind the
    three-state counts 7, 163, 73 is geofence and environment, not biometric and environment
    (c069).
  - The fence term: with one common 3-of-4 fence of independent witnesses unavailable with
    probability `u`, availability is multiplied by `B(u) = (1 − u)⁴ + 4u(1 − u)³`; at
    `p = u = 0.01` the product quorum is live with probability 0.998225 and a flat 6-of-8 with
    the same fence 0.999354; registering a new key (all four witnesses) 0.960596. Static,
    independent failures only (O13).

---

## 10. Open items

Each item gives what is missing and what would close it (the acceptance criterion). The
owner column names who must act: the owner, someone at an external site, or engineering work
in this repository.

| ID | Open item | Acceptance criterion | Needs |
|---|---|---|---|
| O1 | **Done in part (2026-11-25).** Change 35 implements the owner's exact-target rule (§5.5), with failing-first tests and the `RECOVERY_WAIT_EXACT_TARGET` diagnostic. `formal/witness_fence/` (§5.9) models it, with backing kept apart from recording | Remaining: a complete run at two operations per copy (more cores or a further sound reduction); a refinement argument from the code to the model; modelling distinct reply kinds (unasked, in flight, refused) and query-to-write interleavings, which the model folds into one atomic start-up step; the wait's frequency in a real deployment (O7) | engineering |
| O2 | No liveness proof or model for P5 | A TLA+ liveness property (eventual commit) under weak fairness after GST, checked for MaxRound ≤ 2 at 4 × 4 (1 faulty per axis); or a TLAPS proof | engineering |
| O2.L1 | **L1 late-lock liveness (O2, O10; owner ruling D4, 2026-11-30 update; research only).** Current rules: `Live` **Model-checked: violated (counterexample)** at 4 + 1, `{w4}`, `HEIGHT = 2`, `MaxRound = 3` (bounded window, sentinel, reductions R1–R5 Argued; `trace_r2_cur_live_eager`, rerun 2026-11-29 with the same counts). Cause, located by TLC probes: the honest proposer of the first honest-led post-GSR round proposes (`Propose`, no wait) before a late lock's certificate reaches it, and the late locker's lock check refuses the proposal (prevote, and precommit when it later sees a QC), so the round's honest quorum is broken and a commit needs the Byzantine validator. Candidate (wait before proposing + re-sent certificate, `WovenP2_LiveFix.tla`; **research only, not adopted, D4**): inside the model, one conjunct of `Propose` and the fairness of certificate delivery, no lock rule. Outside the model it rests on two unmodelled parts: **the wait is an oracle in the model (realised by a T2 timer, Argued, not modelled) and the re-send is a fairness assumption (a certificate re-broadcast that P5 does not have)**. Safety **Argued** unchanged (it only strengthens a guard) and Model-checked complete, reduced model, from the counterexample's round-2 state with eager delivery (also with every subset of the round-2 Byzantine ballot), where the counterexample is eliminated **by the wait alone** (the re-send is inert after GST); from `Init`, without eager delivery, and from a state with a pre-GST certificate (the only runs that exercise the re-send) **No result**. Liveness of the candidate in general, and the need for the re-send: **Open** (`probes/l1-liveness/README.md` §8). *Earlier L1 record (2026-11-29), kept; superseded by the D4 text above where they differ: the candidate's "bounded / no result" at the derived bound is now the D4 result, and "expected to fail (Derived)" is now the model-checked counterexample:* **Specified, then checked in part (L1, 2026-11-29; research only).** TLC follow-up (`probes/l1-liveness/README.md`, module `formal/formal_p2_corrected/WovenP2_Live.tla`, extending the core unchanged): under the current rules `Live` is **Model-checked: violated (counterexample)** for 4 + 1, `{w4}`, `HEIGHT = 2`, `MaxRound = 3` (bounded window with a sentinel). Within the window one late lock after GST defeats the only honest-led round: `w2` locks `(v2, 1)` in the Byzantine-led round 1 from one Byzantine prevote shown only to it, `e1` proposes in round 2 before its certificate arrives, and no commit forms before the sentinel. TLC's liveness checker reports the lasso from that trace's round-2 state (`trace_r2_cur_live_eager`, 177,542 states, eager delivery); `trace_r2end_check_noreduce` checks that the lasso's end is a fair stop of the unreduced spec. A second late lock on the other value is reachable (a simulation trace), but its effect lies beyond the sentinel. The candidate fix (wait before proposing plus re-sent certificate; a proposal for the owner, not a decision) at the derived bound: **bounded / no result** (60-minute cap, 3.1 M states, 2.0 M queued). Infinite chain, 4 × 4 and heights not checked. `liveness/l1-spec.md`: a `WovenP2_Live` skeleton extending the canonical spec (per-validator delivery, the proposer rotation, timeouts and round skip as actions, GST), `Spec_L = Init ∧ □[Next]_vars ∧ Fair_H ∧ ◇□Stable` with WF per honest action, and the property `∀h : Pending(h) ~> Committed(h)`. Under the current rules it is **expected to fail** (Derived): the late-lock gap (RoF §5.1, O10) gives a fair post-GST behaviour in which one Byzantine validator per axis makes every round fail. Windows from the stabilisation round at 4 × 4: 3 rounds (`f_W + f_E + 1`) with a wait before proposing plus a re-sent lock certificate, 8 (`n_W + n_E`) with the wait alone, none without the wait; an honest proposer from each axis takes 6. So MaxRound ≤ 2 cannot answer O2 | Liveness of the candidate in general and the need for the re-send (Open, D4); The twelve configs of its §4.4, smallest first; a proof of the hold direction (an Apalache inductive invariant or TLAPS); the owner's choice of a replacement for O2's criterion | engineering, then owner |
| O3 | Regimes 1 and 2 at MaxRound = 2 are incomplete in TLC (§2.4). **Induction route (S1; not a project claim):** A written proof of obligation (2), and of `Spec ⇒ □Safety` for every finite set of rounds under H1 and H2, exists (`docs/research/probes/s1-induction/proof.md`), with one independent review (2026-11-30) and no machine check. Per the owner's directive the project does not claim unbounded cross-round safety until the owner accepts this proof or it is machine-checked (TLAPS, which needs H1 as an `ASSUME`). Assumptions: H1 (`Rounds` a finite set of naturals containing 0; not an `ASSUME` of the core) and H2 (`UNSAFE_UNLOCK = FALSE`); the proof's own label is kept in `proof.md` and README §12. Project status for unbounded rounds: **Argued**, not machine-checked (the S1 record of 2026-11-29, README §7). TLC evidence at small constants (README §5 and §12), each run Model-checked (complete) at its constants only: J3 in the local model at MaxRound 1; J2 in the decision-erased local model at MaxRound 2; global, every Byzantine subset: 1 + 1 `{e1}` at MaxRound 2; two honest validators: 2 + 1 `{e1}` at MaxRound 1 with every Byzantine prevote subset, via the erasure lemma written in `proof.md` (no machine check), with the generator's exactness Argued; two honest validators at MaxRound 2: no result (60-minute cap). Round cutoff: **Argued** at 13 rounds (7 values); one within TLC's reach is **Open** | Remaining: the owner's acceptance of `proof.md` as a project claim, or a TLAPS check of it; an `ASSUME Rounds ⊆ Nat` (with `IsFiniteSet(Rounds)` and `0 ∈ Rounds`) in the core, needed before any TLAPS work (H1; a change to the canonical spec, not made here); a cutoff within TLC's reach; the original criterion (complete TLC runs of Regimes 1 and 2 at MaxRound = 2), which is unchanged and still open | engineering |
| O4 | The owner chose the `both` certificate for research (2026-11-25); no canonical or P5 change is authorised. Three rounds at 4 + 1 and 4 × 4 are incomplete; the planted-lock case (§4.4) is a real liveness limit | Complete TLC at 3 rounds (4 + 1) and a refinement before any P5 integration; then an implementation with a failing test first. No round cap, forced withdrawal or forced unlock | engineering, then owner |
| O5 | **Done for the testnet (change 36, 2026-11-26; §5.10).** Change 37 (2026-11-27, §5.10a) closes a gap the O5.1 gate model found in it: each witness round now has one deadline set before its first exchange, and the quiet period runs on an elapsed-time clock that restarts with the witness process (before, a pause in a round's dispatch loop let two copies both be backed across a re-enrolment, reproduced on real processes, and a wall-clock step shortened the quiet period). An anchor per witness (counter, height, seq and state digest per key) that every answer and storage decision reads; protocol-3 receipts bound to the generation; re-enrollment under a new generation and key, seeded from nonce-bound answers of every other witness, after a 5 s quiet period. `test_p5_witness_anchor.py` runs the acceptance test below on real processes, with unanchored controls that reproduce the residuals. `WitnessAnchor.tla`: with the anchor, all three residuals (exact restore, stray refill, two live copies with two forgetting witnesses) are safe and complete in reduced models (no crash or resend, each copy its own operation), and all three are violated without it; one liar with one replaced witness is safe and complete (37,618,856 states); two live copies in the full model is bounded only (no violation in 69.6 million states, not complete). Remaining: a complete check of two live copies in the full model; a real TPM or HSM behind the anchor (the trust assumption, shown to carry the result by a rollback control); two lost anchors in one set cannot be seeded; a multi-host run (O7). Original entry: exact restored backups and wiped witnesses that a stray registration refills (§5.7 residuals) | Per witness, an independently anchored identity, generation and high-water mark that a restore cannot roll back, bound atomically to the witness's durable state; updates and receipts bound to the generation; old generations refused; controlled re-enrollment. A quorum-signed high-water mark kept in rollbackable storage is not enough, nor a counter not bound to the state. Test: two witnesses restored to exactly the stale state, plus a liar or an honest witness behind it, are refused | owner (design), engineering |
| O5.1 | **Designed and modelled, research only (2026-11-26/27; §5.11); not implemented.** Owner's choice option 1: exact (2,1) recovery on anchored witness sets with an explicit authorisation step, recipients that apply `J` only while holding exactly `R`, and a start only on three exact receipts. All 42 crash-matrix waits match its trigger. `WitnessRecovery.tla`: reachable (recovery, resumption after a crash between applications, authorisation with an honest silent witness ahead); controls violated; safe and complete with no faults at one operation per copy; every anchored safety run with a liar, restored or replaced witnesses, or two operations per copy time-limited (no violation in the explored states). Regression tests written first (2026-11-27, §5.11): 32 on real anchored processes, all failing on change 36, all passing on a test oracle (not an implementation), with three mutation controls caught; the anchored crash matrix with recovery off has the same 42 waits. Controlled replay of the 42 baseline stops (the owner's acceptance criterion; `crash_matrix.py --controlled --stops-from`, logs `probes/recovery-o5-1/replay42_controlled.*.out`): `SUMMARY: 42 cases, 0 with anomalies, ... 42 resumed by recovery` on the oracle, twice. On hold for runtime implementation (owner, 2026-11-27). Gate model (2026-11-27, §5.11, `WitnessRecoveryTime.tla`): **no conflicting starts** holds only with challenge expiry plus clock error below the quiet period AND every ordinary round's apply window below the quiet period; the second bound is not enforced by change 36 (a pause in the spawn loop spreads a round), and without it the gate fails, as does change 36's ordinary path alone; complete and safe runs with both bounds; the oracle's conflicting start reproduced. The owner decided the second bound and the clock (2026-11-27; until then this row listed both as outstanding), and change 37 implements them (§5.10a): one deadline per witness round (2.5 s on `CLOCK_BOOTTIME`, set before the first exchange), one 4.0 s window per start-up decision, the quiet period on the witness's elapsed-time clock, restarted in full with each witness process, `check_timing_bounds` at import and at every use, and a client with any anchored endpoint failing closed without a working `CLOCK_BOOTTIME`. Remaining: the first bound (challenge expiry plus clock error below the quiet period), which only an implementation can enforce; two re-enrolments in one window; a complete run with a liar; clock skew between witnesses (the completed runs are without skew, which rests on the containment argument; the direct skew run `rt_ttl0_q4_s1` is time-limited); a hypervisor pause (whether the guest's `CLOCK_BOOTTIME` counts it) is untested; promotion itself is the owner's decision. Original entry: pending-operation recovery for the honest partial write (two at `R`, one at `J`, one silent), research only and only after O5 | A design and a TLA+ model first (four witnesses, threshold 3, one faulty, two concurrent copies, crash and journal boundaries, delayed receipts, restores, generations); the two-restore residual reproduced without the anchor. A request that reached one witness has no quorum proof, so any recovery needs a separate authorised phase before partial application, with its own uniqueness and rollback argument. No timeout, mixed count or genesis-only rule (O1-32C is rejected for promotion) | owner (anchor), engineering |
| O6 | **Done (change 34, 2026-11-25).** A request that two distinct witnesses refuse as `conflicting_equal_sequence_advance` halts the signer and the node (exit code 4, `DUPLICATE_SIGNER_HALT`); one refusal does not. `test_p5_duplicate_signer.py` | Remaining: nothing for detection. Recovery stays an operator's act (remove one copy) | — |
| O7 | Witnesses are not independent; gate G2 | 4 witnesses on 4 hosts under separate operators; testnet across at least 2 machines with real WAN delay; all campaigns pass | external site |
| O8 | Missing artifacts: `--require-all-four` exits 3 | The SIGKILL/mTLS suite, the multi-height/HSM suite, the TLAPS stack with logs, the P5 matrix runner and the P6 manifest builder are supplied and pass through `ingest-drop`; then the command exits 0 | owner (supply) |
| O9 | No TLAPS proof is checked here. An uploaded `tlapm` log (`tlapm_unfolded_refinement_nofp.txt`, supplied in the session of 2026-11-25 and not in the repository) reports "All 246 obligations proved" for files whose hashes do not match this repository's; claim c046 records the earlier P6 manifest's 6,420 |  The `.tla` sources whose hashes match the log are supplied; `tlapm --nofp` is re-run here | owner (supply) |
| O10 | Late-lock gap (RoF §5.1, end) | A failing timing check first; then a wait before proposing or leaving a round, or a re-send of the lock certificate | engineering |
| O11 | **Done (change 33, 2026-11-25).** One pinned TLS connection per peer: C1 p50 607–673 ms before, 325–392 ms after. The A/B re-run with a k = 4 arm (90 runs): no adaptive arm significantly different from fixed (smallest p = 0.3095) | Remaining: a multi-host measurement (O7) | — |
| O12 | The two Ed25519 backends accept different inputs (§7.1): OpenSSL accepts non-canonical encodings of the identity key that the Python code rejects | One strict, versioned policy for both, applied to validator, witness, certificate and roster paths: exact lengths; canonical `y < p` for `A` and `R`; `x = 0` only with sign bit 0; `S < L`; `A` and `R` in the prime-order subgroup and not the identity; duplicate roster keys refused; full admission for any uncached key. The pinned provider fails closed when absent or not the approved build. Negative controls for all 8 torsion points, mixed-order points, non-canonical and negative-zero encodings, lengths and `S ≥ L`; RFC 8032 vectors and the 200 derived keys still pass on both. Not a claim of constant time or key custody (PR #3 Track B, queued behind PR #2) | engineering |
| O13 | **Done in part (research A1, 2026-11-29; §6.5).** `availability_ctmc.py`: a CTMC over the 4,096 failed-sets of 4 Warp, 4 Weft and 4 shared witnesses, with failure and repair rates per group, the fence term (3 of 4) and common-cause shocks (whole groups, symmetric families, and site lists `(w_i, e_i)` and `(w_i, e_i, f_i)` between validators and witnesses). Exact steady state (Fraction) on the 125-state lumped chain whenever the shocks are symmetric (lumpability Proved, Lemma 6.5.1, and checked exactly); the full chain solved numerically for asymmetric shocks with residual `‖πQ‖∞ ≤ 10⁻¹⁴ q_max` enforced and cross-checked against the exact solution to 1.6e-15. Independent closed form `A_W A_E A_F` Proved and reproduced exactly (15.549339090345335 h/yr at `u = 0.99`); monotonicity in `γ` Proved; outage frequency and mean duration exact. Structural (crash/repair) availability only. **Quarantine and correlated storage faults (owner ruling, 2026-11-29; §6.6):** a quarantined witness is a third state, distinct from downtime and from Byzantine. It is reachable but emits no authoritative evidence, it leaves only by operator recovery and never by automatic restart, and it counts against the threshold, never against `|B_eff|`. Per-witness states `U`, `D` (restart `μ`), `Q` (observed storage fault; operator recovery `μ_q` only) and optional `B` (`B_eff`); `Q` counts against the threshold, never against `|B_eff| ≤ 1`. A storage-class shock `λ_c` quarantines every Up member of the class in one event, for the `shared` (4) and `split` (2 + 2) layouts. Lumpability Proved and checked exactly; the independent closed form `p_U = 1/(1 + λ/μ + θ/μ_q)`, `frac_Q = (θ/μ_q)/(λ/μ + θ/μ_q)` and the mean time to loss of threshold (Lemma 6.6.3) Proved and reproduced exactly; the limits `λ_c → 0` (Proved continuous, rate Measured) and `μ_q → ∞` for availability (Measured, gap `Θ(1/μ_q)`); the mean time to the first loss does not return to the crash-only value as `μ_q → ∞` (momentary losses). `P(|B_eff| ≥ 2) = 0` exactly from quarantine alone. That is conditional (Argued) on three things: DG-Q (a leak `Q → B` breaks it, tested), operator recovery returning acknowledged state intact or reconciled (a bad recovery is a `Q → B` route), and the §12.3 signing-permit implementation (M2.1-02), which the model assumes for "`Q` emits no evidence". Three planted generator or predicate errors caught. Illustrative only (all rates assumptions): at MTTR_q 24 h, `θ = 1/8760` h⁻¹ and `λ_c = 10⁻⁴` h⁻¹, `A_fence = 0.99641` (shared) and `0.99652` (split), against 0.99941 without quarantine; `frac_Q` 0.78 and 0.76. **Correlated silent loss** (shock to `B`, §6.6): budget exceedance is first order in the shared-class rate and second order without sharing (singleton closed form Proved; first-order limit Measured). At `λ_B = 10⁻⁵` h⁻¹ per class and 72 h re-enrolment (illustrative), there are 0.0875 (shared), 0.172 (2 + 2) and 7.4e-4 (singletons) exceedance events per year, exact on the model, at illustrative rates (not measured). Deployment constraint (Argued; O16): no two witnesses share a power or storage failure domain in which acknowledged state can be lost silently, unless that domain has passed physical power-loss qualification. Disclosure: `test_residual_check_rejects_a_wrong_law` was never RED, and bc52858's "24 written first" should read 23 (§6.6). Remaining for §6.6: measured storage-fault, operator, common-cause and silent-loss rates; that constraint, written and enforced in deployment; imperfect recovery (`Q → B`) as its own rate; non-exponential and serial operator recovery; a time-to-loss lasting longer than τ; combining quarantine with the validator-witness site shocks. Remaining: correlated parameters estimated from real failure data (all rates in §6.5 are illustrative, not an SLA); compromise transitions (the three-state {HonestUp, Down, Compromised} model is an interface only, 531,441 states or 3,375 lumped); an exact solution for the asymmetric site shocks (a lumping by site); witness availability is not witness agreement on one target (§5.5). Original entry: availability omits repair times; the fence's own term is static only (§9) | A continuous-time Markov model with failure and repair rates per axis, the fence term (3 of 4) included, and common-cause faults between validators and witnesses; exact steady state | engineering |
| O14 | Witness ADVANCE requests are authenticated by TLS pin only (D5) | Requests signed with the validator key as in rev 3; a negative control | engineering |
| O15 | Per-axis threshold signatures (from the CPC review); optional | If adopted: a commit certificate carries one aggregate signature per axis from a vetted library; a verifier accepts it iff the signer set holds at least Q_A of axis A, and refuses forged, duplicate and short sets (negative controls); the certificate byte size and latency are measured against the current 6+ Ed25519 signatures. It needs a dependency outside the stdlib-only suites | owner (decision) |
| O16 | Deployment rule from §6. Witnesses added from §6.6 (2026-11-29, Argued): sharing a power or storage domain in which acknowledged state can be lost silently makes `|B_eff| ≥ 2` a first-order event (one shock on a class of 2 or more exceeds the budget). Exact on the model, at illustrative rates (not measured), that is about 120× (all 4 shared) to 230× (2 + 2) the rate with no sharing | Written deployment requirement: axes as independent trust domains (no shared administrators, custody, update roots or crash domains), each axis spread over crash domains; and no two witnesses in one power or storage failure domain in which acknowledged state can be lost silently, unless that domain has passed the physical power-loss qualification of the M2 spec §5 | owner |
| O17 | CPC as an authenticated validity adapter (application layer only; research) | Canonical binding of policy, transaction, sensor, epoch and a single-use challenge; enrolled sensors with real signatures, freshness and replay checks; negative controls for forgery, replay, withheld readings and substitution. No consensus or signing authority | engineering |
| O18 | CPC/Mu four-state gate (application layer only; reference) | The four-state rule of §9 with typed states from O17; the 1,024-assignment counts reproduced (c068); no fresh draw after a withheld result within an epoch | engineering |
| O19 | Dark Flow as a read-only observer (research) | Direct per-axis counts of authenticated votes and witness answers alongside any dipole; the rank and null-space audit of the layout; calibration and false-alarm measurement. No path from its output to quorum, lock, witness or signer decisions | engineering |
| O20 | Merkle audit proofs for applications (research) | Versioned leaf encoding, domain-separated hashes, root, index and size bound to a finalised block; negative controls for tampering, order, index and replay. Inclusion is not validity or finality | engineering |
| R1 | **Pure witness refinement: specified and Argued (2026-11-29).** See `docs/research/refinement/r1-pure-witness.md`. It defines an abstract transition `S_A` on JSON values and code-point strings, with its own decoder, encoders and RFC 8032 signing; Python is not the authority. The unanchored Python handler and the Rust kernel/witness each refine `S_A`. **Revised after an adversarial review (2026-11-29).** Obligations: **Proved:** R1.5 (under E1, S-SQL and S-TX), R1.6a (replay: the state is unchanged and the bytes are identical within one implementation) and R1.8. **Argued:** R1.6b (the replay receipt equals `S_A`'s; it rests on R1.7's encoder lemma). R1.1, R1.3 and R1.4 are Argued, each with a Proved core. **Argued by reading only:** R1.2 (decoder) and R1.7 (encoders, Ed25519 under assumption A-Ed). The 228,734-step parity is **Python⇄Rust agreement on R-M1 only**. It supports the corollary, not refinement to `S_A`, and cannot detect a divergence both implementations share. **Assumptions for the corollary only:** D2 (the same chunk sequence) and E6 (the same timing). Observations are layered (owner ruling, 2026-11-29). The obligations are over `O_semantic` = (authorisation, decision, durable state, signed evidence). `O_transport` differences (delivered bytes, alerts, termination) are permitted only as rows of the M2 design's §4.4. The H2 property is stated and Argued: an unauthorised connection leaves the state unchanged, gets no receipt and executes no request. Invariants I1 to I5 and I2″ are Proved at the level of `S_A`. I1 is the componentwise monotonic watermark, not `⪰_lex`. I2″ gives one signed tuple per `(k, h, s)` over all receipts, QUERY included; the empty-digest `N₀` is the exception. Client invariant CI-0 (an empty-digest receipt never counts as backing) is Argued from the runner's client; a regression test is wanted. No implementation disagrees with `S_A` inside the domain, by reading. §5.1, §5.2 and §5.12 are corrected in place, each marked "(corrected in R1, 2026-11-29)". **R1c, refinement over the quarantined store (2026-11-29; `0e7d408`; revision 1, `122b5fb`; `docs/research/refinement/r1c-quarantined-store.md`).** A layer `S_Q` over `S_A` adds health `H`, the connection's open transaction `T`, the marker `M`, the established image `D` and process events, including a crash or power loss between `COMMIT` and the barrier. **Proved at `S_Q`:** Q-STABLE, Q-NOSIGN, the spec §12.5 order, Q-RESTART; Q-NOWRITE (a quarantined ADVANCE runs no statement, and QUERY signs nothing); TX (a healthy store has no open transaction) and Q0 (every §12.3 trigger quarantines); the one-step fail-closed inclusion of `S_Q` in `S_A`; and R1.6a-Q (a replay never changes state and emits exactly `receipt(k, v)` or no signed evidence). **Proved at `S_Q` with the restart premise:** L-H (`Healthy ⟹ X = D`) and R-abs (every signed state is committed and established); a run-level simulation of `S_A` with `X_A = D`; I2″ over runs with crashes and honest power losses. The restart premise is `start`'s `D := X`; at the code it needs R_power and, after an observed fault, operator recovery under DG-Q or the sticky-failure assumption (§5.13). **Argued at the code:** `store.rs` and `server.rs` implement `S_Q`, with the store's critical sections as linearization points; the 25 store lib tests at `0e7d408` are scenario evidence. **Measured on the model:** 60,000 generated events with 0 violations, and nine wrong models caught, among them "retry clears H" and "a failed ROLLBACK does not quarantine". **Finding F1 (at `0e7d408`; fixed in `911e485`):** a quarantined QUERY read the database before it was refused, and with a hot journal that read could write to the faulted storage; QUERY now checks health before any database access (`guard:quarantine_before_read`), reproduced at the wire in S5.once. **Open:** RA (restart authorization after an observed fault, which is DG-Q); R_power (a deployment gate; dishonest power losses break I2″); the fence composition R1.12 | Remaining: R1.9 (durable transaction) and R1.10 (crash and cross-language restart), with the M2 store, barrier and crash-cut tests (R2); R1.11 (concurrency, M2 gate 9) and R1.12 (a refinement mapping from `S_A` to `WitnessFence.tla`'s witness action, part of O1), in R3; mechanising the guard-structure refinement (TLA+/Apalache or Kani), as in the document's §6 | engineering |
