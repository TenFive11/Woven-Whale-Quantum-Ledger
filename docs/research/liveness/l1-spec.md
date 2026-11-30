# L1 (open item O2): a liveness specification for the woven P2 protocol

Research work package L1, owner-authorised on 2026-11-29 as research, in parallel with milestone 2.
**This was written as a specification only.** When written, no TLC, Apalache or TLAPS run had
been made, no `.tla` file added, and the skeleton in §2 not parsed. The follow-up of 2026-11-29
(`docs/research/probes/l1-liveness/README.md`) made the module and ran TLC; §5 gives the current
status of each item.

Sources: `formal/formal_p2_corrected/WovenP2_Core.tla` (the canonical spec, "Core" below),
`formal/tlc/README.md` ("TLC README"), `docs/research/woven-maths-current.md` ("maths"),
`docs/research/rule-of-five-and-unasking.md` ("RoF"), and the P5 runner
`verification/run_p5_multiheight_testnet.py` ("P5"), read for the round, timeout and proposer rules
that maths §1 and §3 describe.

The owner's direction, which this document follows:

- weak fairness of the aggregate `Next` is not enough; fairness is stated per honest action;
- the specification has the shape `Spec_L = Init ∧ □[Next]_vars ∧ Fair_H ∧ ◇□Stable`;
- the property is continuing progress, `∀h : Pending(h) ~> Committed(h)`, not only `◇Commit`;
- a two-round bound is suspect with eight rotating proposers and adversarial placement;
- the model must not manufacture progress through artificial terminal states;
- the late-lock gap is addressed before any liveness claim.

## 0. Summary

1. Core cannot state liveness as it stands. Every vote is visible to every validator as soon as it
   is cast (Core lines 72–81), there are no proposals, proposer, timeouts or GST, and rounds advance
   at will (line 185). The planted lock and the late lock both need a vote shown to **one**
   validator, so neither can even be expressed in Core (§1).
2. `WovenP2_Live` (§2) extends Core and adds per-validator delivery, the proposer rotation
   `v[(h + r) mod 8]`, timeouts and round skips as actions, the lock-certificate relay of change 11,
   GST and a stabilisation round `gsr`. Each honest step is a Core step with a stronger guard, so
   `Spec_L` implies Core's `Spec` and inherits its safety results (to be checked, §4).
3. **Round bounds at 4 × 4 with one Byzantine validator per axis and adversarial placement** (§2.7):
   - an honest proposer within `f_W + f_E + 1 = 3` consecutive rounds;
   - two honest-led rounds within `f_W + f_E + 2 = 4`;
   - an honest proposer from **each** axis within `max(n_W + f_E, n_E + f_W) + 1 = 6`;
   - a given honest validator's own turn within `n_W + n_E = 8`.

   Which bound the property needs depends on the rules. With a wait before proposing and a
   re-sent lock certificate, the bound is 3 rounds from `gsr`. With the wait alone it is 8. Under
   the current rules no finite bound exists.
4. **Under the current rules (P5 changes 9 to 11), L1's property is expected to FAIL** (§3). The
   late-lock gap gives a fair, eventually stable behaviour in which one Byzantine validator per
   axis makes every round fail. Each such round has one late lock, alternating between two values.
   It needs no pre-GST state: any post-GST height whose round-0 proposer is Byzantine is enough.
   This is Derived (for the bounded window, now model-checked; see §5, L1.7).
5. The O2 acceptance criterion as written ("checked for MaxRound ≤ 2 at 4 × 4") cannot answer the
   question. Three rounds hold no stabilisation round followed by a 3-round window, and they cannot
   tell the current rules from the fixed ones (§2.7). The configs in §4 need
   `MaxRound = GSR_MAX + K`, which is 4 at 4 × 4 for the fixed rules.

---

## 1. What the liveness property needs from `WovenP2_Core`, and what is missing

### 1.1 Used as they are

All line numbers below refer to `formal/formal_p2_corrected/WovenP2_Core.tla`.

| Element | Lines | Use in L1 |
|---|---|---|
| `Warp`, `Weft`, `Byzantine`, `Values`, `Rounds`, flags | 26–29 | Constants. L1 fixes `UNLOCK_ENABLED = TRUE`, `UNSAFE_UNLOCK = FALSE`, `CRASH_ENABLED = FALSE` and `DUMP_BYZ = FALSE` (§2.1) |
| `fw`, `fe`, `qw`, `qe`, `Quorum` | 47–57 | Product quorum for QCs. Reused unchanged |
| `curRound`, `step` | 62 | Round and step of each honest validator. The variant function of the progress argument |
| `lockedVal`, `lockedRound` | 62 | Locks. These decide refusals (change 9) and what a proposer proposes (change 10) |
| `prevotes`, `precommits` | 63 | Honest votes **sent**. L1 reads them as the send log, not as what each validator has seen |
| `pvProofHist` | 63, 110, 130 | The unlock proof that a prevote recorded. Kept for Core's precommit guard (line 162) |
| `decided` | 63, 111 | `Committed` is stated on it |
| `byzPrevotes`, `byzPrecommits` | 64 | Byzantine votes **sent**. Their delivery to each honest validator is a new, unfair action |
| `HonestPrevoteValue` | 115–133 | Called with the proposal's value only (ProcessProposal, §2.4) |
| `HonestPrevoteNil` | 135–144 | Called only on a refusal (change 9) or a propose timeout |
| `HonestPrecommitAndLock` | 146–169 | Called only with a **locally** delivered QC for the proposal's value |
| `HonestPrecommitNil` | 171–180 | Called only on a prevote timeout |
| `HonestAdvanceRound` | 182–188 | Called only after a precommit (to `r + 1`) or on a round skip |
| `HonestDecide` | 190–197 | Called on a locally delivered precommit QC, or on a relayed commit certificate |
| `ByzantinePrevote`, `ByzantinePrecommit` | 226–240 | The adversary's sends. They are unchanged and unfair |
| `CoreInductiveInv`, `Inv` | 329–347 | Safety. Inherited if `Spec_L ⇒ Spec` (§2.9) |

### 1.2 Missing for liveness

| Missing | Where Core stands | Why liveness needs it |
|---|---|---|
| **Per-validator message delivery** | `PrevoteSigners` and `PrecommitSigners` (72–78) take the union of all sent votes. `HasPrevoteQC` (80) is global, and the precommit guard reads it (157) | A planted lock (RoF §5.1) and a late lock (§3) are a QC that **one** honest validator sees. With global sets, every honest validator sees every QC as soon as it exists. That removes the adversary's main liveness power, so a liveness pass on Core would be unsound for P5 |
| **Proposals and the proposer rotation** | Inlined away (lines 6–8). Any honest validator may prevote any value (121) | Progress comes from honest validators prevoting **the proposer's** value. Maths §1 (lines 43–44) and P5 `scheduled_proposer` (975–977) give `v[(h + r) mod (n_W + n_E)]` with `v = warp ++ weft` |
| **The proposer's choice** (changes 10, 11) | Absent | P5 `choose_proposal` (1239–1250) proposes, in order: the newest certificate known from an earlier round, with its proof; else the proposer's own locked value; else the scheduled value. Claims 5.2 and 5.4 (RoF lines 207, 213) rest on this choice |
| **Lock-certificate relay** (change 11) | Absent | A certificate rides once on the precommit (P5 4045–4049). It is learned from precommits and from proposals' proofs (3854, 3866). The 0.2 s re-broadcast re-sends votes **without** it (4084–4087) |
| **Timeouts as actions** | `HonestPrevoteNil` and `HonestPrecommitNil` are enabled at any time in their step (135–180) | Post-GST progress depends on the order of events. A timeout must not fire before the honest messages it waits for have arrived, and must fire otherwise. P5: `round_timeout` (1096–1100), the propose and prevote steps (3985–4067), and the precommit step's `2T(r)` wait (4069–4073) |
| **Leaving a round at once after a Nil precommit** | Not distinguished | P5 increments `cur_round` in the same step as the Nil precommit (4055–4067), with no precommit wait. This is the root of the late-lock gap (§3) |
| **Round skip** (change 1) | `HonestAdvanceRound` takes any `rNext > curRound` at any time (185) | Unrestricted, an honest validator can run ahead forever. That is adversarial scheduling of honest behaviour, which fairness cannot rule out. The rule is maths §2.5 (lines 86–88), P5 `skip_target_round` (1183–1187) and `has_honest_member` (982–985) |
| **GST and the stabilisation round** | Absent | `◇□Stable` must have a state predicate to stand on (§2.3) |
| **Fairness** | `Spec == Init /\ [][Next]_vars` (268). Safety only | `Fair_H` (§2.5) |
| **A conjunctive fault bound** | `DisjunctiveFaultBound` (52–53) is the safety assumption | Liveness is claimed only for at most `f_A` faulty validators on **every** axis (maths lines 39–40, 70) |
| **Unbounded rounds** | `Rounds` is a finite constant (27) | `~>` over infinite behaviours needs either unbounded rounds (TLAPS, §4.3) or a cutoff that is argued sound (the sentinel, §2.6) |
| **Heights** | Excluded (line 21) | `∀h` needs height advance. Single-height first, then composition (§2.8) |
| **The witness fence** | Excluded (line 21) | Every signing needs 3 of 4 witness receipts (maths §5). P5 retries after a shortfall (change 16). Modelled abstractly in §2.4 and §2.5 |

`DUMP_BYZ = TRUE` (lines 15–19, 247–253) and the TLC README reductions `MC_MaxAdversary`,
`MC_MaxAdvSym`, `MC_NoDecide` and `MC_Lean` (TLC README lines 16–25) **do not transfer to liveness.**
Each one is justified by the monotonicity of the guards in the message sets. That argument covers
safety only: there, adding Byzantine messages can only enable more. For liveness the adversary's
power lies in **withholding** messages and **choosing the recipient**, and a full dump visible to
everyone removes exactly that power. `MC_Lean` also drops the honest Nil votes, which carry the
timeouts. No symmetry reduction is usable either (§4.1).

---

## 2. Proposed module `WovenP2_Live` (skeleton, in this document only)

### 2.1 Design decisions

- **D1, refinement of Core.** Each honest action of `WovenP2_Live` is a Core action conjoined with
  a stronger guard and with updates to the new variables only. Each Byzantine send is a Core
  action. Deliveries, proposals and `EnterGST` leave Core's variables unchanged. So every step
  either is a Core step or leaves Core's variables unchanged, and `Spec_L ⇒ Spec` with the
  identity mapping. TLC checks this as `PROPERTY CoreSpec` (§4).
- **D2, views.** `prevotes` and `precommits` in Core are the logs of what honest validators
  **sent**. What validator `n` has seen is its own votes plus `dlvPv[n]` and `dlvPc[n]`. A QC that
  `n` acts on must be in `n`'s view.
- **D3, no fairness for the adversary.** Byzantine sends, the delivery of Byzantine messages, and
  the delivery of lock certificates sent before GST under P5's send-once rule all go without
  fairness.
- **D4, Stable as guards, not as fairness.** After GST, the timing assumptions become extra guards
  on timeout actions, as in S2 to S5 below. A timeout that would fire too early in P5 is simply not
  enabled post-GSR. The guards are the abstraction of "the step timeout outlasts message delay plus
  skew", and §2.3 lists what it costs to discharge them.
- **D5, no artificial progress.** The cutoff is a **sentinel round** `MaxRound` (§2.6). An honest
  validator may enter it but plays no step in it. Deciding and delivery stay enabled there, so a
  commit certificate formed in a played round still reaches everyone. A behaviour that enters the
  sentinel without a commit certificate violates `Inv_CommitByCutoff`. It is reported, not hidden.
  No action forces a commit, a decision or a synchronous round.

### 2.2 Constants and assumptions

| Constant | Meaning |
|---|---|
| `ROTATION` | The tuple `warp ++ weft`, e.g. `<<w1, w2, w3, w4, e1, e2, e3, e4>>` (maths §1) |
| `HEIGHT` | Rotation offset of the modelled height: `Proposer(r) = ROTATION[(HEIGHT + r) mod N]`. The adversary cannot choose `h`, but every offset occurs at some height (§2.8) |
| `SCHEDULED` | The value an honest proposer proposes with no certificate and no lock (P5 `height_values[h]`) |
| `GSR_MAX` | Before GST no honest validator enters a round `≥ GSR_MAX`. Then `gsr ≤ GSR_MAX` |
| `K_CUTOFF` | The claimed window. A commit certificate exists in a round `< gsr + K_CUTOFF` |
| `LATE_LOCK_WAIT` | O10 option "a wait before proposing". Post-GSR, an honest proposer proposes only once no honest validator can still lock below its round, and every lock certificate from below that is bound to arrive has reached it. A certificate is bound to arrive if it was sent after GST, or with `CERT_RESEND` |
| `CERT_RESEND` | O10 option "a re-send of the lock certificate". Certificates sent before GST are delivered fairly. `FALSE` is P5's send-once rule |
| `NoProposal` | Model value |

### 2.3 `Stable`, and the timing it abstracts

`Stable == gst`. The single action `EnterGST` sets `gst` and never resets it. It also fixes `gsr`,
the first round that **no** honest validator had entered at GST, which is
`1 + max(curRound)`. Round `gsr - 1` may straddle GST. That straddling round is the reason for the
flush built into the definition of `gsr` (§2.7, `K_two`).

When `gst` holds and `r ≥ gsr`, the following assumptions enter as guards:

- **S1.** Every honest message is eventually delivered to every honest validator. This holds for
  votes, which P5 re-broadcasts every 0.2 s (4084–4087), for proposals, and for commit
  certificates (change 5). Lock certificates sent before GST are covered only with `CERT_RESEND`.
  S1 is a fairness condition (§2.5), not a guard.
- **S2.** In a round with an honest proposer, no honest validator times out its propose step
  before that proposal reaches it.
- **S3.** No honest validator `n` times out its prevote step in round `r` before every honest
  validator's prevote of `r` has reached `n`. A validator that skipped `r` and has no prevote there
  is excused.
- **S4.** No honest validator leaves round `r` after a **value** precommit before every honest
  precommit of `r` has reached it. P5 waits `2T(r)` for this (4069–4073).
- **S5.** The witness fence answers every signing request. That needs at most one faulty witness
  and the others timely (maths §5.3, §5.5).
- **S6.** No crash of an honest validator. `CRASH_ENABLED = FALSE`. A crashed validator counts
  against `f_A` (maths §1).

**Not** assumed, on purpose: nothing makes a validator's **precommit or lock certificate** reach
the next proposer before that proposer proposes. P5 has no such wait, and S3 covers prevotes
only. Assuming it would manufacture the fix. `LATE_LOCK_WAIT` is the variant that adds it.

Timing obligations, all Open:

- **T1.** S2 to S4 hold from some round `r_T` on, given GST, the message delay `Δ`, the skew
  between round entries and `T(r) = base (1 + r/2)` (maths §3.2). `gsr` must be taken
  `≥ r_T`. That linear growth eventually exceeds any fixed `Δ` plus skew is the intended argument.
  The skew bound under round skips is not written anywhere yet.
- **T2.** The `LATE_LOCK_WAIT` guard is realised by a wait of at least `Δ` plus skew before
  proposing, with the propose timeout `T(r)` at least that wait plus `Δ`.
- **T3.** S5 follows from the witness round deadline (change 37, 2.5 s) exceeding `Δ` and the
  witness processing time. That needs at most one faulty witness, which O7's independence question
  bears on.

### 2.4 The module

The module also needs `Max(S) == CHOOSE x \in S : \A y \in S : y <= x`. The skeleton below was
written before any parse; the parsed and fixed module is
`formal/formal_p2_corrected/WovenP2_Live.tla` (§5, L1.2).

```tla
------------------------------ MODULE WovenP2_Live ------------------------------
(* Liveness extension of WovenP2_Core (L1, open item O2). Specification only:   *)
(* not parsed, not checked. See docs/research/liveness/l1-spec.md.              *)
EXTENDS WovenP2_Core, Sequences, TLC

CONSTANTS ROTATION, HEIGHT, SCHEDULED, GSR_MAX, K_CUTOFF,
          LATE_LOCK_WAIT, CERT_RESEND, NoProposal

N        == Len(ROTATION)
MaxRound == GSR_MAX + K_CUTOFF            \* sentinel: may be entered, never played
Max(S)   == CHOOSE x \in S : \A y \in S : y <= x

ASSUME LiveAssumptions ==
    /\ ~DUMP_BYZ /\ ~CRASH_ENABLED /\ UNLOCK_ENABLED /\ ~UNSAFE_UNLOCK     \* D3, S6
    /\ Rounds = 0..MaxRound
    /\ N = Cardinality(Validators) /\ {ROTATION[i] : i \in 1..N} = Validators
    /\ \A i \in 1..N : (ROTATION[i] \in Warp) <=> (i <= Cardinality(Warp)) \* warp ++ weft
    /\ Cardinality(Byzantine \cap Warp) <= fw                              \* conjunctive bound:
    /\ Cardinality(Byzantine \cap Weft) <= fe                              \* maths §1, §2.2
    /\ SCHEDULED \in Values /\ Cardinality(Values) >= 2
    /\ HEIGHT \in 0..(N - 1) /\ GSR_MAX >= 1 /\ K_CUTOFF >= 1
    /\ LATE_LOCK_WAIT \in BOOLEAN /\ CERT_RESEND \in BOOLEAN
    /\ NoProposal \notin [v : Values, vr : {-1} \cup Rounds]

Proposer(r) == ROTATION[((HEIGHT + r) % N) + 1]          \* P5 scheduled_proposer
Prop        == [v : Values, vr : {-1} \cup Rounds]

VARIABLES
    proposals,   \* [Rounds -> Prop \cup {NoProposal}]   honest proposal of each round
    byzProps,    \* SUBSET [r : Rounds, v : Values, vr : {-1} \cup Rounds]
    firstProp,   \* [Honest -> [Rounds -> Prop \cup {NoProposal}]]  first one received (setdefault)
    proofs,      \* [Honest -> SUBSET [r : Rounds, v : Values]]  certificates learned from proofs
    dlvPv,       \* [Honest -> SUBSET vote records]  others' prevotes delivered (honest or Byzantine)
    dlvPc,       \* [Honest -> SUBSET vote records]  others' precommits delivered
    certs,       \* SUBSET [s : Honest, r : Rounds, v : Values, pre : BOOLEAN]  lock certificates sent
    dlvCert,     \* [Honest -> SUBSET certs]
    gst,         \* BOOLEAN; Stable == gst
    gsr          \* first round no honest validator had entered at GST (-1 before)

liveVars == <<proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>
allVars  == <<vars, liveVars>>

Stable  == gst
PostGSR(r) == gst /\ r >= gsr
CanEnter(r) == gst \/ r < GSR_MAX                         \* GST comes before round GSR_MAX
Playing(n)  == curRound[n] < MaxRound

\* ---- local views (D2) ----
SeenPv(n) == {m \in prevotes : m.s = n} \cup dlvPv[n]
SeenPc(n) == {m \in precommits : m.s = n} \cup dlvPc[n]
LocalPvQC(n, r, v) == v \in Values /\ Quorum({m.s : m \in {x \in SeenPv(n) : x.r = r /\ x.v = v}})
LocalPcQC(n, r, v) == v \in Values /\ Quorum({m.s : m \in {x \in SeenPc(n) : x.r = r /\ x.v = v}})
WeakCert(n, r) ==                                         \* change 1, maths §2.5
    LET S == {m.s : m \in {x \in SeenPv(n) \cup SeenPc(n) : x.r = r}}
    IN  Cardinality(S \cap Warp) > fw \/ Cardinality(S \cap Weft) > fe
KnownCerts(n) ==                                          \* change 11: own lock, relayed, proofs
    {[r |-> c.r, v |-> c.v] : c \in {x \in certs : x.s = n} \cup dlvCert[n]} \cup proofs[n]

ChooseProposal(n, r) ==                                   \* P5 choose_proposal (changes 10, 11)
    LET older  == {c \in KnownCerts(n) : c.r < r}
        newest == CHOOSE c \in older : \A d \in older : d.r <= c.r
    IN  IF older # {} THEN [v |-> newest.v, vr |-> newest.r]
        ELSE IF lockedVal[n] \in Values THEN [v |-> lockedVal[n], vr |-> -1]
        ELSE [v |-> SCHEDULED, vr |-> -1]

LockAllows(n, p, r) ==                                    \* P5 _lock_refusal, negated
    \/ lockedVal[n] = Nil
    \/ lockedVal[n] = p.v
    \/ p.vr >= 0 /\ lockedRound[n] <= p.vr /\ p.vr < r /\ HasPrevoteQC(p.vr, p.v)
CoreVr(n, p) == IF lockedVal[n] \in Values /\ lockedVal[n] # p.v THEN p.vr ELSE -1

\* ---- Stable guards (§2.3) ----
AllHonestPrevotesIn(n, r) ==                              \* S3
    \A m \in Honest \ {n} :
        \/ \E x \in dlvPv[n] : x.s = m /\ x.r = r
        \/ curRound[m] > r /\ ~\E x \in prevotes : x.s = m /\ x.r = r
AllHonestPrecommitsIn(n, r) ==                            \* S4
    \A m \in Honest \ {n} :
        \/ \E x \in dlvPc[n] : x.s = m /\ x.r = r
        \/ curRound[m] > r /\ ~\E x \in precommits : x.s = m /\ x.r = r
CertsFlushed(n, r) ==                                     \* LATE_LOCK_WAIT (T2)
    /\ \A m \in Honest : curRound[m] >= r \/ (curRound[m] = r - 1 /\ step[m] = "PRECOMMIT")
    /\ \A c \in certs : (c.r < r /\ (~c.pre \/ CERT_RESEND)) => (c.s = n \/ c \in dlvCert[n])
    \* A timed wait cannot wait for a certificate that may never come: one sent once before
    \* GST and lost is not waited for (otherwise this guard would deadlock the round).

Learn(n, r, p) ==                                         \* receipt of a valid proposal
    /\ firstProp' = [firstProp EXCEPT ![n][r] = IF @ = NoProposal THEN p ELSE @]
    /\ proofs' = [proofs EXCEPT ![n] = IF p.vr >= 0 THEN @ \cup {[r |-> p.vr, v |-> p.v]} ELSE @]

\* ---- honest actions ----
Propose(n) ==
    LET r == curRound[n] IN
    /\ Playing(n) /\ n = Proposer(r) /\ step[n] = "PROPOSE" /\ proposals[r] = NoProposal
    /\ (LATE_LOCK_WAIT /\ PostGSR(r)) => CertsFlushed(n, r)
    /\ proposals' = [proposals EXCEPT ![r] = ChooseProposal(n, r)]
    /\ firstProp' = [firstProp EXCEPT ![n][r] = ChooseProposal(n, r)]
    /\ UNCHANGED <<vars, byzProps, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

ProcessProposal(n) ==                                     \* prevote on receipt; change 9
    LET r == curRound[n]  p == firstProp[n][r] IN
    /\ Playing(n) /\ step[n] = "PROPOSE" /\ p # NoProposal
    /\ IF LockAllows(n, p, r) THEN HonestPrevoteValue(n, p.v, CoreVr(n, p))
                              ELSE HonestPrevoteNil(n)
    /\ UNCHANGED liveVars

TimeoutPropose(n) ==
    LET r == curRound[n] IN
    /\ Playing(n) /\ step[n] = "PROPOSE" /\ firstProp[n][r] = NoProposal
    /\ PostGSR(r) => Proposer(r) \in Byzantine            \* S2
    /\ HonestPrevoteNil(n) /\ UNCHANGED liveVars

PrecommitOnQC(n) ==                                       \* change 11: certificate rides once
    LET r == curRound[n]  p == firstProp[n][r] IN
    /\ Playing(n) /\ step[n] = "PREVOTE" /\ p # NoProposal /\ LocalPvQC(n, r, p.v)
    /\ HonestPrecommitAndLock(n, p.v)
    /\ certs' = certs \cup {[s |-> n, r |-> r, v |-> p.v, pre |-> ~gst]}
    /\ UNCHANGED <<proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, dlvCert, gst, gsr>>

TimeoutPrevote(n) ==
    LET r == curRound[n]  p == firstProp[n][r] IN
    /\ Playing(n) /\ step[n] = "PREVOTE"
    /\ ~(p # NoProposal /\ LocalPvQC(n, r, p.v))          \* P5 tries the QC branch first
    /\ PostGSR(r) => AllHonestPrevotesIn(n, r)            \* S3
    /\ HonestPrecommitNil(n) /\ UNCHANGED liveVars

AdvanceAfterNil(n) ==                                     \* P5 4055-4067: no precommit wait
    LET r == curRound[n] IN
    /\ Playing(n) /\ step[n] = "PRECOMMIT" /\ OwnPrecommit(n, r) = Nil /\ CanEnter(r + 1)
    /\ HonestAdvanceRound(n, r + 1) /\ UNCHANGED liveVars

AdvanceAfterValue(n) ==                                   \* P5 4069-4073: the 2T(r) wait
    LET r == curRound[n] IN
    /\ Playing(n) /\ step[n] = "PRECOMMIT" /\ OwnPrecommit(n, r) \in Values /\ CanEnter(r + 1)
    /\ PostGSR(r) => AllHonestPrecommitsIn(n, r)          \* S4
    /\ HonestAdvanceRound(n, r + 1) /\ UNCHANGED liveVars

SkipRound(n) ==                                           \* change 1, any step
    LET T == {t \in Rounds : t > curRound[n] /\ WeakCert(n, t)} IN
    /\ Playing(n) /\ T # {} /\ CanEnter(Max(T))
    /\ HonestAdvanceRound(n, Max(T)) /\ UNCHANGED liveVars

Decide(n) ==
    /\ \E r \in Rounds, v \in Values : LocalPcQC(n, r, v) /\ HonestDecide(n, r, v)
    /\ UNCHANGED liveVars

CatchUp(n) ==                                             \* change 5: commit certificates re-sent
    /\ \E m \in Honest, r \in Rounds : decided[m] # Nil /\ HonestDecide(n, r, decided[m])
    /\ UNCHANGED liveVars

\* ---- delivery ----
DeliverVote(n) ==                                         \* honest votes: re-broadcast (S1)
    \/ \E m \in prevotes : m.s # n /\ m \notin dlvPv[n]
         /\ dlvPv' = [dlvPv EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPc, certs, dlvCert, gst, gsr>>
    \/ \E m \in precommits : m.s # n /\ m \notin dlvPc[n]
         /\ dlvPc' = [dlvPc EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, certs, dlvCert, gst, gsr>>

DeliverProposal(n) ==
    \E r \in Rounds : proposals[r] # NoProposal /\ firstProp[n][r] = NoProposal
        /\ Learn(n, r, proposals[r])
        /\ UNCHANGED <<vars, proposals, byzProps, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

DeliverCert(n, fairOnly) ==                               \* send-once unless CERT_RESEND
    \E c \in certs : c.s # n /\ c \notin dlvCert[n] /\ (fairOnly => (~c.pre \/ CERT_RESEND))
        /\ dlvCert' = [dlvCert EXCEPT ![n] = @ \cup {c}]
        /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, gst, gsr>>

\* ---- adversary and environment: no fairness ----
ByzSend == \E b \in Byzantine, r \in Rounds, v \in Values :
               (ByzantinePrevote(b, r, v) \/ ByzantinePrecommit(b, r, v)) /\ UNCHANGED liveVars

ByzPropose(r, v, vr) ==                                   \* P5 verify_proposal drops the rest
    /\ Proposer(r) \in Byzantine
    /\ vr = -1 \/ (vr \in Rounds /\ vr < r /\ HasPrevoteQC(vr, v))
    /\ byzProps' = byzProps \cup {[r |-> r, v |-> v, vr |-> vr]}
    /\ UNCHANGED <<vars, proposals, firstProp, proofs, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

ByzDeliverProp(n) ==
    \E p \in byzProps :
        /\ firstProp[n][p.r] = NoProposal \/ (p.vr >= 0 /\ [r |-> p.vr, v |-> p.v] \notin proofs[n])
        /\ Learn(n, p.r, [v |-> p.v, vr |-> p.vr])
        /\ UNCHANGED <<vars, proposals, byzProps, dlvPv, dlvPc, certs, dlvCert, gst, gsr>>

ByzDeliverVote(n) ==                                      \* to one recipient, at any time
    \/ \E m \in byzPrevotes \ dlvPv[n] : dlvPv' = [dlvPv EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPc, certs, dlvCert, gst, gsr>>
    \/ \E m \in byzPrecommits \ dlvPc[n] : dlvPc' = [dlvPc EXCEPT ![n] = @ \cup {m}]
         /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, certs, dlvCert, gst, gsr>>

EnterGST ==
    /\ ~gst /\ gst' = TRUE
    /\ gsr' = 1 + Max({curRound[n] : n \in Honest})
    /\ UNCHANGED <<vars, proposals, byzProps, firstProp, proofs, dlvPv, dlvPc, certs, dlvCert>>

\* ---- specification ----
Init_L ==
    /\ Init
    /\ proposals = [r \in Rounds |-> NoProposal] /\ byzProps = {}
    /\ firstProp = [n \in Honest |-> [r \in Rounds |-> NoProposal]]
    /\ proofs = [n \in Honest |-> {}]
    /\ dlvPv = [n \in Honest |-> {}] /\ dlvPc = [n \in Honest |-> {}]
    /\ certs = {} /\ dlvCert = [n \in Honest |-> {}]
    /\ gst = FALSE /\ gsr = -1

HonestStep(n) ==
    \/ Propose(n) \/ ProcessProposal(n) \/ TimeoutPropose(n) \/ PrecommitOnQC(n)
    \/ TimeoutPrevote(n) \/ AdvanceAfterNil(n) \/ AdvanceAfterValue(n) \/ SkipRound(n)
    \/ Decide(n) \/ CatchUp(n)

Next_L ==
    \/ \E n \in Honest : HonestStep(n) \/ DeliverVote(n) \/ DeliverProposal(n) \/ DeliverCert(n, FALSE)
    \/ ByzSend
    \/ \E r \in Rounds, v \in Values, vr \in {-1} \cup Rounds : ByzPropose(r, v, vr)
    \/ \E n \in Honest : ByzDeliverProp(n) \/ ByzDeliverVote(n)
    \/ EnterGST

Fair_H ==                                                 \* §2.5: per honest action
    /\ \A n \in Honest :
         /\ WF_allVars(Propose(n))         /\ WF_allVars(ProcessProposal(n))
         /\ WF_allVars(TimeoutPropose(n))  /\ WF_allVars(PrecommitOnQC(n))
         /\ WF_allVars(TimeoutPrevote(n))  /\ WF_allVars(AdvanceAfterNil(n))
         /\ WF_allVars(AdvanceAfterValue(n)) /\ WF_allVars(SkipRound(n))
         /\ WF_allVars(Decide(n))          /\ WF_allVars(CatchUp(n))
         /\ WF_allVars(DeliverVote(n))     /\ WF_allVars(DeliverProposal(n))
         /\ WF_allVars(DeliverCert(n, TRUE))

Spec_L   == Init_L /\ [][Next_L]_allVars /\ Fair_H /\ <>[]Stable   \* the owner's shape
Spec_TLC == Init_L /\ [][Next_L]_allVars /\ Fair_H /\ WF_allVars(EnterGST)
\* EnterGST stays enabled until taken (CanEnter blocks rounds >= GSR_MAX before GST),
\* and gst is never reset, so WF_allVars(EnterGST) implies <>[]Stable.

\* ---- properties ----
Pending   == \E n \in Honest : decided[n] = Nil
Committed == \A n \in Honest : decided[n] # Nil
Live      == Pending ~> Committed                         \* single height; §2.8 for all h

CommitQCBefore(k) == \E r \in Rounds, v \in Values : r < k /\ HasPrecommitQC(r, v)
Inv_CommitByCutoff ==                                     \* bounded form, a safety property
    (gst /\ \E n \in Honest : curRound[n] >= gsr + K_CUTOFF) => CommitQCBefore(gsr + K_CUTOFF)

CoreSpec == Spec                                          \* D1: checked as a PROPERTY
================================================================================
```

### 2.5 `Fair_H`, action by action

An honest action needs only weak fairness (WF) when, once enabled, it stays enabled until it is
taken or until a step of the same validator makes it moot. It needs strong fairness (SF) when
something the validator does not control can disable it again while it is pending.

| Action | Fairness | Why |
|---|---|---|
| `Propose(n)` | WF | Enabled while `n` is proposer, in PROPOSE and has not proposed. Post-GSR, S2 stops the other honest validators timing out, so nothing disables it. A skip is `n`'s own step. With `LATE_LOCK_WAIT` the guard `CertsFlushed` is monotone once true: no honest validator goes back to a lower round, and certificates are only added |
| `ProcessProposal(n)` (proposal processing) | WF | Enabled once a proposal for `n`'s round is in `firstProp`, which is never removed, while `n` is in PROPOSE. `TimeoutPropose(n)` is then disabled. Only `n`'s own skip can disable it |
| `TimeoutPropose(n)` | WF | Its guard only gets weaker as time passes (`firstProp` empty). After GSR it is enabled only in Byzantine-led rounds, where its firing is what P5's timer guarantees |
| `PrecommitOnQC(n)` (voting) | WF | The local QC is monotone. The prevote timeout is disabled while the QC is present (P5's branch order). Byzantine messages can only add votes. If Core's guard refuses, the action is not enabled at all; P5 then waits for a skip (change 9 "not changed"), which `SkipRound` covers |
| `TimeoutPrevote(n)` | WF | S3's guard is monotone (deliveries only add, skipped validators stay skipped). It can be disabled only by a QC for the proposal arriving, which enables `PrecommitOnQC(n)` instead |
| `AdvanceAfterNil(n)`, `AdvanceAfterValue(n)` (round progression) | WF | Guards are monotone. Only `n`'s own skip disables them |
| `SkipRound(n)` | WF | `WeakCert` is monotone in deliveries. The target can only rise, and taking any skip satisfies the obligation |
| `Decide(n)`, `CatchUp(n)` | WF | Enabled from the moment a QC or a decided peer exists until `n` decides |
| `DeliverVote(n)`, `DeliverProposal(n)` (message delivery) | WF, per recipient | The pending set only grows until delivered. **The aggregate per recipient is enough here only because the message universe is finite in the model.** Each delivery adds a new element, so continuous enabledness with WF delivers every sent message. In an unbounded-round spec (TLAPS) this must be `\A m : WF(Deliver(n, m))` per message, or a newer message could starve an older one. TLC uses the aggregate because the conjunct count is otherwise `|Honest|² × |Rounds| × (|Values| + 1) × 2` |
| `DeliverCert(n, TRUE)` | WF | Certificates sent after GST always, before GST only with `CERT_RESEND`. P5's send-once certificate sent before GST gets **no** fairness. It may be lost, which is the real code (RoF line 215) |
| Witness exchanges (fence) | WF under S5; SF if S5 is weakened | The skeleton folds the fence into each signing action. Under S5 that is sound for liveness. Fairness constrains only infinite suffixes, and a fence stall before GST is a finite delay of `n`, which the scheduler can already produce. If a later model keeps a flapping fence after GST (`FenceDown` and `FenceUp` with honest witnesses answering only infinitely often), every signing action of `n` is enabled intermittently. Each then needs **SF**, not WF: WF would let the scheduler pick exactly the moments the fence is down. If channels are made explicit with loss and P5's 0.2 s re-send, delivery needs SF for the same reason (fair-lossy links) |
| `EnterGST` | WF | It realises `◇□Stable` (comment in the module) |
| Byzantine sends and delivery, `ByzPropose`, `DeliverCert(n, FALSE)` for certificates sent before GST without re-send | **none** | Adversary (D3) |

No honest action here needs SF under S1 to S6. Every honest guard is monotone in the message sets,
and the adversary can only add messages, never remove them. SF enters only with the weaker
stability assumptions listed in the fence row.

### 2.6 `Pending`, `Committed`, the property, and the sentinel

- **Single height.** `Live == Pending ~> Committed`, with `Committed` meaning that **every** honest
  validator has decided. That is what lets each of them start the next height. In one height,
  `Init ⇒ Pending` and `decided` is stable, so `Live` is equivalent to `◇□Committed`. The
  continuing form appears with heights (§2.8).
- **Bounded form.** `Inv_CommitByCutoff` states: "once some honest validator enters round
  `gsr + K_CUTOFF`, a commit certificate exists in an earlier round". It is a safety property, so
  TLC checks it as an `INVARIANT`, which is much cheaper than `PROPERTY Live`. Its soundness as
  evidence for `Live`:
  - No action of the model reads a round above `gsr + K_CUTOFF` before some honest validator has
    entered it.
  - A Byzantine vote alone cannot make a weak certificate: at most `f_A` per axis.
  - So every behaviour of the unbounded model, cut at its first entry into round
    `gsr + K_CUTOFF`, is a behaviour of the bounded model.

  This needs checking as a lemma (§5, L1.6).
- **The sentinel.** The model's `MaxRound = GSR_MAX + K_CUTOFF` is entered but not played. Commit
  and delivery go on there, so `Live` can hold in the bounded model only through a commit
  certificate formed in a played round. A model that let the last round commit by fiat, ran it
  synchronously, or took `Committed ∨ AtLastRound` as the goal would manufacture progress. This
  skeleton does none of those.

### 2.7 The cutoff question: how many rounds, and why fewer is vacuous or unsound

**Rotation facts (4 × 4, `f_W = f_E = 1`).** The proposer of round `r` is `v[(h + r) mod 8]` with
`v = w1 w2 w3 w4 e1 e2 e3 e4`. The adversary chooses which `f_W` Warp and `f_E` Weft validators are
faulty. Through the GST time it also chooses which round is `gsr`. Each line below follows from the
block structure of `v` and was also enumerated for every placement and starting round (Appendix A):

- **`K_any = f_W + f_E + 1 = 3`: consecutive rounds until an honest proposer.** A run of faulty
  proposers cannot cross a whole block, since `f_A < n_A`. So it is at most a faulty suffix of one
  block plus a faulty prefix of the next, which is `f_W + f_E`. The worst placements are
  `{w4, e1}` from `w4`, or `{e4, w1}` from `e4`. Maths §3.3 states the same run length
  (Measured, exhaustive).
- **`K_two = f_W + f_E + 2 = 4`: two honest-led rounds.** At most one faulty run fits before the
  second honest proposer.
- **`K_both = max(n_W + f_E, n_E + f_W) + 1 = 6`: an honest proposer from each axis.** The longest
  stretch with no honest Weft proposer is the whole Warp block plus the faulty Weft validators on
  either side of it, `n_W + f_E`, and symmetrically for Warp. The worst case is `{w1, e1}` from
  `w1`: `w1(B) w2 w3 w4 e1(B) e2`. The first honest Weft proposer comes in the 6th round.
- **`K_holder = n_W + n_E = 8`: a given honest validator's own turn** (the period of the rotation).

At 4 Warp + 1 Weft (`f_E = 0`) the four bounds are 2, 3, 5 and 5. At 7 × 7 they are 5, 6, 10 and
14 (Appendix A).

**Which window each rule set needs after `gsr`** (all Argued from RoF Claims 5.2 and 5.4, which
are themselves Derived, not model-checked; all Open):

| Rules | Window `K` | Why |
|---|---|---|
| Current P5 (changes 9–11; leave a round at once after a Nil precommit; send-once certificate) | **none** | The late-lock chain (§3) makes every round fail |
| Re-send of the certificate only (O10 option 2) | **none** | The chain needs only that the next proposer proposes before the new certificate arrives. A re-send arrives later still |
| Wait before proposing only (O10 option 1), send-once | `K_holder = 8` | A certificate sent and lost before GST is known only to its holder `H`. Other proposers propose an older one, and `H` refuses. If the Byzantine validators complete a new QC, its certificate (sent after GST) reaches the next proposer during the wait, and that round commits (Claim 5.4). If they do not, `H`'s own turn commits (Claim 5.2). `H`'s turn comes within 8 rounds |
| Wait **and** re-send | `K_any = 3` | Post-GSR, every honest proposer knows every honest lock's certificate when it proposes (`CertsFlushed`). Claim 5.4 applies to the first honest-led round from `gsr` on |
| Wait and re-send, but `gsr` defined as the round in progress at GST (no flush) | `K_two = 4` | The round straddling GST can still fail. The definition of `gsr` in §2.3 avoids this |

`K_both = 6` is the window for an argument that needs an honest Warp-led **and** an honest
Weft-led round. No step of Claims 5.2 or 5.4 needs that. P5 has **one** proposer per round for both
axes (maths §1), and an honest proposer of either axis gives a full product proposal. `K_both` is
recorded because the owner asked for it. Any config sized for `K_holder = 8` covers it.

**Required `MaxRound`.** `MaxRound = GSR_MAX + K`. `GSR_MAX ≥ 1` allows at least one round of
pre-GST history (a planted lock), the extra round is the sentinel, and `HEIGHT` puts the worst
faulty run at `gsr`. At 4 × 4 with Byzantine validators `{w4, e1}` and `GSR_MAX = 1`, we have
`gsr = 1`. `HEIGHT = 2` gives proposers `w3, w4(B), e1(B), e2, …` for rounds 0, 1, 2, 3. So:

- wait and re-send: `K = 3`, `MaxRound = 4`;
- wait only: `K = 8`, `MaxRound = 9`.

**Why a smaller `MaxRound` is vacuous or unsound:**

- **Unsound as a failure.** If `MaxRound < GSR_MAX + K_any`, some placement has no honest-led round
  in `[gsr, MaxRound)`. A `PROPERTY Live` run then stops at the last round and reports a violation
  caused by running out of rounds. That violation would appear for the corrected rules too.
  `Inv_CommitByCutoff` with `K < K_any` fails in the same way, for the same reason (config L6 in
  §4.4 is that control).
- **Unsound as a pass.** The usual repair for that false failure is to make the last round special:
  deliver everything, allow no Byzantine action, decide by fiat, or count "reached the last round"
  as success. Each repair manufactures the progress being checked.
- **Vacuous.** "MaxRound ≤ 2" (O2's criterion) means `Rounds = {0, 1, 2}`. Then either GST is at
  round 0 and there is no pre-GST history, or `GSR_MAX = 1` and the window `[1, 2]` holds two
  rounds, less than `K_any = 3`.
  - With GST at 0 and an honest round-0 proposer, every behaviour commits in round 0 under the
    current and the corrected rules alike.
  - With the worst placement at round 0, both fail.

  Neither outcome tells the rules apart, and neither touches the late-lock question. A "commit
  within two rounds after GST" claim is false at 4 × 4 even for the corrected rules, since
  `{w4, e1}` can lead both rounds.
- **No finite `MaxRound` shows the current rules failing `Live` by itself.** The bounded model can
  show only that no commit happens by the sentinel. That is `Inv_CommitByCutoff` violated for every
  `K` that fits. The infinite counterexample needs the lasso argument of §3, an unbounded-round
  tool (§4.2), or a round-relative abstraction with its own soundness proof.

### 2.8 Heights: `∀h : Pending(h) ~> Committed(h)`

A multi-height module `WovenP2_LiveMH` would add `height ∈ [Honest -> Heights]`, per-height copies
of Core's state (locks reset per height), proposer offset `h`, and `EnterHeight(n)` on a commit
certificate, with WF justified by change 5's re-broadcast. Then:

```tla
Pending(h)   == \E n \in Honest : height[n] <= h
Committed(h) == \A n \in Honest : height[n] > h
LiveAll      == \A h \in Heights : Pending(h) ~> Committed(h)
```

TLC cannot explore it at any useful size. The plan is a composition argument, all Open:

- **M1.** The single-height `Live` holds for every `HEIGHT ∈ 0..N−1`.
- **M2.** Every honest validator enters `h + 1` after `Committed(h)` (WF of `EnterHeight`).
- **M3.** No state carries over between heights except the signer's durable floor, which maths §5
  treats separately.
- **M4.** A height opened before GST is covered by `GSR_MAX` and a round-shift argument. The
  pre-GST lock configurations that matter are those reachable in `GSR_MAX` rounds. That this is
  enough is a small-model claim, Open; `GSR_MAX = 2` covers locks on two values in two rounds (the
  RoF §5.1 double lock).

Under the current rules `LiveAll` is expected to fail at a **post-GST** height, with no pre-GST
state at all (§3).

---

## 3. The late-lock gap as a liveness counterexample

### 3.1 The pattern

RoF §5.1 (line 215) and P5 change 11 (lines 87–94) state the gap. A lock taken so late in a round
that its certificate reaches the next proposer after that proposer has proposed makes that round
fail. It "could still hold a height open; this needs timing … but it is not excluded".

Restated as a behaviour of `Spec_L` under the current rules (`LATE_LOCK_WAIT = CERT_RESEND =
FALSE`), at 4 × 4 with one Byzantine validator per axis (`b_W`, `b_E`) and values `{V, X}`,
`V = SCHEDULED`:

**Start**, at the first post-GSR round `g` whose proposer is Byzantine. A height whose round 0 has a
Byzantine proposer works, and with `HEIGHT` fixed by `h`, two heights in eight have one. Say the
proposer is on axis `A`.

- It sends a valid proposal for `X` to every honest validator except one on axis `A`. That one
  times out, which S2 allows in a Byzantine-led round.
- Five honest validators prevote `X`, two on `A` and three on the other axis.
- `b_A` prevotes `X` and delivers it to **one** honest validator `H_g` that prevoted `X` and is not
  `Proposer(g + 1)`, just before `H_g`'s prevote timeout.
- `H_g` sees 3 + 3 and locks `(X, g)`, sending its certificate with the precommit.
- Every other honest validator holds all six honest prevotes (S3 holds), sees 2 + 3, times out,
  precommits Nil and enters `g + 1` at once (P5 4055–4067).

**Step**, in every round `r > g`. The invariant at the start of `r` is:

- (i) exactly one honest validator, `H_{r−1}`, holds the newest lock `(x_{r−1}, r−1)`, and its
  certificate has not reached `Proposer(r)`;
- (ii) the newest certificate `Proposer(r)` knows is older than `r − 1`, on the other value, or
  there is none;
- (iii) there is no commit certificate.

The round then runs:

1. `Proposer(r)` proposes by `choose_proposal`: the other value with an older proof, or `V` with
   no proof. A Byzantine proposer sends the same proposal to all.
2. `H_{r−1}` refuses, since its lock is newer than the proof and on another value, and prevotes Nil
   at once (change 9).
3. The other five prevote. A lock on the proposed value is released by the proof, which is newer
   than any lock but `H_{r−1}`'s.
4. On `H_{r−1}`'s axis only two honest prevotes exist. The Byzantine validator **of that axis**
   adds the third and delivers it only to `H_r`, which prevoted and is not `Proposer(r + 1)`.
5. `H_r` locks `(x_r, r)` late. Everyone else times out, precommits Nil and moves on.
6. `Proposer(r + 1)` proposes before `H_r`'s certificate reaches it. The certificate arrives during
   round `r + 1`, which S1 requires; that is the only delivery the adversary delays, and only
   within one round.

(i) to (iii) hold again, with the values swapped. Rounds continue without end, with the two
values alternating.

**Fairness check.**

- Every honest action that stays enabled is taken. Every honest message, certificates included,
  is delivered. `EnterGST` is taken, and S2 to S6 hold.
- The adversary chooses only the content of its votes, their single recipient, and their timing.
  None of that has a fairness obligation.
- One honest precommit for a value per round, plus at most one Byzantine precommit per axis, gives
  at most 2 per axis, below `Q_A = 3`. So no commit certificate ever forms.
- The behaviour therefore satisfies `Fair_H ∧ ◇□Stable` and violates `Live`, and with heights it
  violates `LiveAll` at that height.

Requirements:

- a Byzantine validator on the axis of each round's refuser. At 4 × 4 that is every axis. At 4 × 1
  the adversary keeps every `H_r` on Warp, which is always possible: two honest Warp prevoters
  remain, and at most one is the next proposer;
- at least two values;
- message delay `> 0`.

No double-signing is needed. Status: **Derived**, Open. It is the expected outcome of configs L1,
L2, L3, L9 and L11 (§4.4). The infinite behaviour follows from the bounded trace by the shift
`r ↦ r + 2` with the two values swapped. The proposer identities differ under that shift, but the
step uses only "`H_r` ≠ `Proposer(r + 1)`" and "the refuser's axis has a Byzantine validator", and
both hold at every round. That shift argument is the part to write out in full (L1.7).

### 3.2 What the maths doc already has for it

| Mechanism | Where | Effect on this pattern |
|---|---|---|
| Changes 9, 10, 11 (Nil on refusal; the proposer attaches its certificate; relay and newest-certificate proposal) | P5 lines 55–94; RoF §5.1 | Close the **untimed** planted lock and the alternating re-lock (Measured on the testnet). They do not close the timed late lock. The pattern above runs on top of them |
| O10: "a failing timing check first; then a wait before proposing or leaving a round, or a re-send of the lock certificate" | maths line 978; RoF line 215 ("Not done") | Only an acceptance criterion, with no rule implemented. Per §2.7 the **wait** is what closes the chain, and the re-send alone does not. The re-send is needed together with the wait to reach `K = 3` rather than 8. That ordering is a finding of this document (Open) and refines O10's "or" |
| Withdrawal (Mu) with the `both` certificate | maths §4.4 line 169; O4 (line 971) | Not in P5 (no canonical or P5 change is authorised). In the chain, each round gets 3 honest Nil precommits on the axis away from `H_r`, but only 2 on `H_r`'s own axis. So a `both`-axes certificate forms only if the Byzantine validator joins, at the adversary's discretion, as in the planted-lock row of §4.4. An `either`-axis certificate would form every round, but it gives up Regime 2 safety (RoF §8), and O4 rules out forced withdrawal. Mu does not rescue L1 |
| Timeout backoff `T(r) = base (1 + r/2)` | maths §3.2; P5 1093–1100 | Discharges S2 to S4 eventually (T1). It does not help here: the gap lies between a validator's own lock and the **next** proposer's proposal, and P5 never waits there |

### 3.3 Expected result

- **Under the current rules, L1's property is expected to FAIL.** That is `Live` for any height
  that opens with a Byzantine-led round after GST, or with an unknown planted lock at GST, and
  `LiveAll` as a whole. It should be recorded as a finding once L1 or L11 reproduces it.
- **With a wait before proposing** (`LATE_LOCK_WAIT`) **and a re-sent certificate**
  (`CERT_RESEND`), it is expected to hold, with a commit within `K_any = 3` rounds from `gsr`
  (Argued).
- **With the wait alone**, it is expected to hold within 8 rounds (Argued).
- Neither fix touches a signing rule. Timeouts decide liveness only (maths §3.4), so Core's safety
  results are unaffected. D1 makes that checkable.

---

## 4. Checking plan

No run was made in this package (the follow-up runs are in §5 and the probe README). All runs below are for later, smallest first, each with a time cap
and its log written to a file (CLAUDE.md; TLC README first).

### 4.1 TLC

- **Modules to write later.** `formal/formal_p2_corrected/WovenP2_Live.tla`, which is §2.4 parsed
  and fixed, run with `formal/tlc/run_core.sh`. Also `WovenP2_LiveEager.tla`: the same, except that
  an honest vote is delivered to every honest validator in the step that sends it. Lock
  certificates, proposals and Byzantine messages keep their own delivery. Eager behaviours are a
  **subset** of `Spec_L`'s, so a violation found with it is real, as with the search constraints in
  the TLC README (line 78). A pass with it is not evidence.
- **Symmetry is not usable.**
  - TLC does not support symmetry reduction soundly for liveness checking.
  - The proposer schedule distinguishes every validator, and `SCHEDULED` distinguishes the values,
    so no non-trivial symmetry group exists even for the invariants.
  - The symmetric runs in the TLC README (e.g. `unask_4x1_both`, 570,582 states, against 3,192,900
    without symmetry at line 85) give no guide to the size of this model.
- **Temporal-property cost.**
  - `PROPERTY Live` makes TLC keep the behaviour graph and search its strongly connected
    components. Each WF conjunct is checked on them: 13 per honest validator plus one, so 53 at
    4 × 1 and 79 at 4 × 4.
  - Expect several times the time and disk of the BFS for the same state graph, and use
    `-lncheck final`.
  - So: invariants first (`Inv_CommitByCutoff`, `Inv`, `PROPERTY CoreSpec`), then `PROPERTY Live`
    only on configs whose invariants pass, plus one current-rules control (L9).
- **State-space estimate.** `formal/tlc/results/` does not exist in this tree. The counts come from
  the TLC README tables:

  | Run (TLC README line) | Distinct states | Time | Rate |
  |---|---|---|---|
  | `p2_4x4_1each_r0`, Core 4 × 4, one round, global view (61) | 40,191,200 | 18 min | ≈ 37,000 /s |
  | `unaskcrash_4x1_either`, 4 + 1, two rounds (121) | 13,155,136 | 11 min 53 s | ≈ 18,400 /s |
  | `unask_4x1_r3_both`, 4 + 1, three rounds, symmetric; incomplete, 13.9 M queued (123) | 37,511,928 | 40 min | ≈ 15,600 /s |
  | `unask_1x1_r3_either` to `r4` (92, 93) | 95,061 to 3,946,152 | – | ×41 per round |

  On this 4-CPU machine, two effects pull in opposite directions:
  - Per-validator views multiply states. Each honest message to each honest recipient is a
    delivery bit, about 27 per round at 4 + 1, before causality cuts that down.
  - Live's honest rules remove most of Core's nondeterminism. A prevote is fixed by the proposal,
    Nil comes only by timeout or refusal, and rounds advance only by timeout or skip.

  The resulting estimates:
  - **4 + 1, `Rounds = 0..3`: 10⁶ to 10⁹ distinct states, so 1 min to about 18 h.** The range is
    that wide on purpose. The first step is a 20-minute capped run of L7 that records distinct
    states per depth, extrapolated before anything longer is started.
  - **4 + 1, `Rounds = 0..6`**: expect more than 10⁹ (10× to 40× per round). Only the eager
    variant, and only for violations.
  - **4 × 4, any multi-round config**: not feasible exhaustively, since Core's single round already
    takes 40.2 M states with the global view. Use `-simulate` with the eager variant for the
    current-rules counterexample (L11). The hold direction at 4 × 4 is out of TLC's reach (§4.2,
    §4.3).

### 4.2 Apalache (to be pinned to a release at least two weeks old, per CLAUDE.md; not installed here)

- **A1, bounded search for the current-rules counterexample at 4 × 4** (`Inv_CommitByCutoff` with
  `K = 3`, eager variant). The chain costs about 20 steps per round with eager delivery and about
  80 with explicit delivery. Lengths of 60 to 100 steps are probably too slow. Use it only if TLC
  `-simulate` (L11) finds nothing.
- **A2, an inductive invariant for the good-round lemma**: Claim 5.4 together with
  `CertsFlushed`, at fixed sizes (4 × 4) with **symbolic, unbounded rounds**, with `--length=1`
  from the invariant. This is the most useful non-TLC check of the hold direction. It needs an
  inductive strengthening of `CoreInductiveInv` with the view and certificate facts, which is
  research in itself. Scope: one round of the argument, not `Live`.
- **Temporal properties.** Recent Apalache releases can search for lasso-shaped counterexamples to
  temporal properties, with fairness written into the property's antecedent. This must be
  confirmed against the pinned release's manual before it is relied on. If supported, it is the
  route to an **infinite** counterexample for the current rules without the §3 shift argument.

### 4.3 TLAPS (not installed here; O9)

- **Scope.** `Spec_L ⇒ Live` for the corrected rules (wait and re-send), parametric in `n_W`,
  `n_E`, `f_W` and `f_E`, with unbounded rounds and per-message WF delivery. Then `LiveAll` by M1
  to M4.
- **Lemmas:**
  - **R**, rotation: every `K_any`-window holds an honest proposer. This is arithmetic.
  - **P**, round progression: after GST every honest validator leaves every round `≥ gsr` or
    decides. WF1 per action from `Fair_H`.
  - **G**, the good round: S1 to S5 plus `CertsFlushed` plus an honest proposer give a commit
    certificate in that round. Needs `CoreInductiveInv` lifted through D1.
  - **L**, combination by the leads-to lattice over rounds.
- **Effort.** Large. TLAPS cannot produce the current-rules counterexample; that remains §3's
  argument plus a TLC trace.

### 4.4 Configs to run later

Constants common to all:

- `Values = {v1, v2}`, `SCHEDULED = v1`;
- `Nil`, `LockedUnknown`, `ABSENT` and `NoProposal` as model values;
- `UNLOCK_ENABLED = TRUE`, `UNSAFE_UNLOCK = FALSE`, `CRASH_ENABLED = FALSE`, `DUMP_BYZ = FALSE`;
- `GSR_MAX = 1`, `Rounds = 0..GSR_MAX + K_CUTOFF`;
- `SPECIFICATION Spec_TLC`, no `SYMMETRY`, `CHECK_DEADLOCK FALSE`;
- every config also has `INVARIANT Inv` and `PROPERTY CoreSpec`.

Validator sets:

- **4 + 1**: Warp `{w1..w4}`, Weft `{e1}`, `Byzantine = {w4}`, `ROTATION = <<w1,w2,w3,w4,e1>>`.
  - `HEIGHT = 2` unless a row says otherwise. Proposers by round: `w3, w4(B), e1, w1, w2, w3,
    w4(B)`. The faulty one sits at `gsr = 1`.
  - L4 and L5 use `HEIGHT = 3`: `w4(B), e1, w1, w2, w3, w4(B), e1`. Their scenario needs a
    Byzantine-led round **before** GST, to plant a lock on the non-scheduled value whose
    certificate is then lost.
  - L7 and L10 are also run for every other `HEIGHT ∈ 0..4` (M1, §2.8).
- **1 + 4**: Warp `{w1}`, Weft `{e1..e4}`, `Byzantine = {e1}`, `ROTATION = <<w1,e1,e2,e3,e4>>`,
  `HEIGHT = 0`.
- **4 × 4**: Warp `{w1..w4}`, Weft `{e1..e4}`, `Byzantine = {w4, e1}`,
  `ROTATION = <<w1,…,w4,e1,…,e4>>`, `HEIGHT = 2`. Proposers by round:
  `w3, w4(B), e1(B), e2, …`.

| # | Config | Size | `LATE_LOCK_WAIT` / `CERT_RESEND` | `K_CUTOFF` (`MaxRound`) | Check | Expected |
|---|---|---|---|---|---|---|
| L1 | `live_4x1_cur_k2.cfg` | 4 + 1 | F / F | 2 (3) | `Inv_CommitByCutoff`; eager first | violated (§3 chain from round 1) |
| L2 | `live_4x1_cur_k5.cfg` | 4 + 1 | F / F | 5 (6) | same; eager only | violated: no bound even at `K_holder` |
| L3 | `live_4x1_resend_k5.cfg` | 4 + 1 | F / T | 5 (6) | same; eager only | violated: re-send alone does not close it |
| L4 | `live_4x1_wait_k2.cfg` (`HEIGHT = 3`) | 4 + 1 | T / F | 2 (3) | `Inv_CommitByCutoff` | violated: `w4` plants `(v2, 0)` before GST, its certificate is lost, and `e1` and `w1` propose `v1` without proof |
| L5 | `live_4x1_wait_k5.cfg` (`HEIGHT = 3`) | 4 + 1 | T / F | 5 (6) | same | holds (`K_holder`): the holder's own turn comes by round 4. Likely beyond TLC; at best bounded |
| L6 | `live_4x1_wr_k1.cfg` | 4 + 1 | T / T | 1 (2) | same | violated: the control for a cutoff below `K_any` |
| L7 | `live_4x1_wr_k2.cfg` | 4 + 1 | T / T | 2 (3) | same | **holds**. The first run: a 20-minute cap to measure growth |
| L8 | `live_4x1_wr_k2_live.cfg` | 4 + 1 | T / T | 2 (3) | `PROPERTY Live` | holds |
| L9 | `live_4x1_cur_k2_live.cfg` | 4 + 1 | F / F | 2 (3) | `PROPERTY Live` | violated (bounded witness; read with §3) |
| L10 | `live_1x4_wr_k2.cfg` | 1 + 4 | T / T | 2 (3) | `Inv_CommitByCutoff` | holds (mirror of L7) |
| L11 | `live_4x4_cur_k3.cfg` | 4 × 4 | F / F | 3 (4) | same; eager, `-simulate` | violated |
| L12 | `live_4x4_wr_k3.cfg` | 4 × 4 | T / T | 3 (4) | same | holds. Not feasible in TLC; Apalache A2 or TLAPS |

Command form, for later:

```sh
formal/tlc/run_core.sh WovenP2_Live.tla live_4x1_wr_k2.cfg -lncheck final > <log> 2>&1
```

What a result would mean:

- A violation of L1, L2, L3, L9 or L11 is a real behaviour of `Spec_L`. With the §3 shift argument
  it becomes the failing timing check that O10 asks for first.
- A completed L7, L8 or L10 is **Model-checked (complete)** for those constants only. L5 or L12
  without completion is at most bounded. Neither is a proof of `LiveAll`.

---

## 5. Status

Everything here was written as **Open (specification)**. The follow-up of 2026-11-29
(`docs/research/probes/l1-liveness/README.md`) turned §2.4 into
`formal/formal_p2_corrected/WovenP2_Live.tla` and ran TLC; the rows below say what changed.
Nothing is claimed as Proved or Measured.

| Item | Status | Basis | What would change it |
|---|---|---|---|
| L1.1 What Core lacks for liveness (§1) | Open | Reading, with line references | Review |
| L1.2 `WovenP2_Live` skeleton (§2.4) | **Parsed and run** (2026-11-29) | `WovenP2_Live.tla`: SANY parse, TLC runs. Two guards of the skeleton deadlocked for every rule set and were fixed in the model: S4 and `CertsFlushed` now excuse a validator that holds a QC its lock refuses (P5 has no timeout branch there; M1), and S2 excuses an honest proposer stuck below the round (M2). Reductions R1–R5 are Argued, not checked | Review of M1, M2 and R1–R5 |
| L1.3 `Stable` (S1–S6) and its timing obligations (T1–T3) | Open | Written | An argument for T1 (skew under round skips), T2 and T3 |
| L1.4 `Fair_H` per honest action, WF/SF choice (§2.5) | Open | Argued per action | Review; TLAPS lemma P |
| L1.5 Rotation bounds 3, 4, 6, 8 at 4 × 4 (§2.7) | Open | Block argument plus enumeration (Appendix A); not used for any claim yet | Committing the enumeration as a test, if adopted |
| L1.6 Soundness of the bounded form and the sentinel (§2.6) | Open | Argued | A written lemma; TLAPS |
| L1.7 Late-lock chain: `Live` and `LiveAll` **expected to fail** under the current rules (§3) | **Model-checked: violated (counterexample)** for the bounded window at 4 + 1, `{w4}`, `HEIGHT = 2`, `MaxRound = 3` (L9's constants); the infinite chain is still Derived | Within the window one late lock after GST defeats the only honest-led round: in round 1 (Byzantine-led) `w2` locks `(v2, 1)` from one Byzantine prevote shown only to it; `e1` proposes in round 2 before `w2`'s certificate arrives, `w2` refuses, and no commit forms before the sentinel. TLC's liveness checker reports `PROPERTY Live` violated from that trace's round-2 state (`trace_r2_cur_live_eager`, 177,542 distinct states, complete, eager delivery). In its lasso `w1` and `e1` both lock `(v1, 2)`; `w1` is `Proposer(3)`, so that round is not an instance of §3.1 step 4, which the window does not need. That the lasso's end is a fair stop of the unreduced spec is checked by `trace_r2end_check_noreduce` (REDUCE off, after the 9 certificate deliveries the reduction hid). A simulation trace with a second late lock on the other value (`_sim_alt`: `e1` locks `(v1, 2)`) is also reachable, but its effect lies beyond the sentinel. Exhaustive runs from `Init` did not finish | L2, L3, L11; the shift argument written out |
| L1.8 Wait plus re-send: expected to hold with `K = 3`; wait alone with `K = 8` | Open (Argued); TLC **bounded / no result** | Argued from RoF Claims 5.2 and 5.4, both Derived. L8 (4 + 1, `MaxRound = GSR_MAX + K_any = 3`, `PROPERTY Live`) stopped at its 60-minute cap with 3,102,421 distinct states and 2,043,369 queued. From the counterexample's round-2 state, with eager delivery, no violation (155,098 states, complete), which is a subset of behaviours and not evidence. The fix is a proposal for the owner. **Owner ruling D4: research only, not adopted.** The D4 follow-up (`docs/research/probes/l1-liveness/README.md` §8) wrote the candidate as `WovenP2_LiveFix.tla` (inside the model, one conjunct of `Propose` and the fairness of certificate delivery; no lock rule), located the blocking transition by TLC probes (the round-2 `Propose` without a wait, then the lock check of the late locker), and found no safety violation: safety unchanged by construction (Argued), Model-checked complete (reduced model, R1–R5 Argued) from the counterexample's round-2 state with eager delivery (also with every subset of the round-2 Byzantine ballot), where the counterexample is eliminated by the wait alone (the re-send is inert after GST); from `Init`, without eager delivery and from a state with a pre-GST certificate No result. "One conjunct" is minimal inside the model only: the wait is an oracle in the model (realised by a T2 timer, Argued, not modelled) and the re-send is a fairness assumption (a certificate re-broadcast that P5 does not have); whether the re-send is needed is Open | L7, L8, L10 complete; L12 by Apalache A2 or TLAPS |
| L1.9 Re-send alone does not close the gap (refines O10's "or") | Open | Derived | L3 violated |
| L1.10 O2's criterion "MaxRound ≤ 2 at 4 × 4" cannot answer O2 (§2.7) | Open | Derived | Owner's decision on a replacement criterion |
| L1.11 Heights: M1–M4 composition (§2.8) | Open | Plan | TLAPS, or a written argument |
| L1.12 Runtime estimates (§4.1) | **Observed** for 4 + 1, `Rounds = 0..3` (2 workers) | Liveness mode ran at about 40,000 to 64,000 distinct states per minute and no run from `Init` finished within its cap, even with eager delivery and a quiet round 0; one round from a trace state takes about 155,000 to 180,000 distinct states with eager delivery and more than 390,000 without | — |

---

## Appendix A: rotation enumeration

The bounds of §2.7 for every faulty placement (exactly `f_A` per axis) and every starting round. It
runs in well under a second. It was run once in a scratch directory and is not committed as a test.

```python
from itertools import combinations

def bounds(nw, ne):
    fw, fe = (nw - 1) // 3, (ne - 1) // 3
    W = [f"w{i+1}" for i in range(nw)]
    E = [f"e{i+1}" for i in range(ne)]
    v = W + E
    N = len(v)
    res = dict.fromkeys(("any", "two", "both", "holder"), 0)
    for bw in combinations(W, fw):
        for be in combinations(E, fe):
            B = set(bw) | set(be)
            for s in range(N):
                def first(pred, need=1):
                    c = 0
                    for L in range(1, 3 * N + 1):
                        c += pred(v[(s + L - 1) % N])
                        if c >= need:
                            return L
                res["any"] = max(res["any"], first(lambda p: p not in B))
                res["two"] = max(res["two"], first(lambda p: p not in B, 2))
                res["both"] = max(res["both"], max(first(lambda p: p not in B and p in W),
                                                   first(lambda p: p not in B and p in E)))
                res["holder"] = max(res["holder"],
                                    max(first(lambda p, x=x: p == x) for x in v if x not in B))
    return res

for nw, ne in ((4, 4), (4, 1), (1, 4), (5, 5), (7, 7)):
    print(nw, ne, bounds(nw, ne))
```

Output:

| Size | `f_W`, `f_E` | any | two | both | holder |
|---|---|---|---|---|---|
| 4 × 4 | 1, 1 | 3 | 4 | 6 | 8 |
| 4 + 1 | 1, 0 | 2 | 3 | 5 | 5 |
| 1 + 4 | 0, 1 | 2 | 3 | 5 | 5 |
| 5 × 5 | 1, 1 | 3 | 4 | 7 | 10 |
| 7 × 7 | 2, 2 | 5 | 6 | 10 | 14 |

Each row matches `f_W + f_E + 1`, `f_W + f_E + 2`, `max(n_W + f_E, n_E + f_W) + 1` and `n_W + n_E`.
