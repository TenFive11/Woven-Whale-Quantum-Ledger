# Woven-Whale-Quantum-Ledger: the mathematics, current state (2026-11-25)

This document gathers in one place every formula, rule and theorem that the protocol and its
tests rely on. For each one it states how far it is established, and it ends with the open
items, each with an acceptance criterion.

The code it describes is `verification/run_p5_multiheight_testnet.py` (P5, through change 32)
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

**2.4 Across rounds (Model-checked).**
- Regime 1 (`{w1} / {e1}`) and Regime 2 (`{w1, w2} / {e1}`) are safe. The checks are complete
  for `MaxRound ≤ 1` and bounded for `MaxRound = 2`.
- Regime 3 (`{w1, w2} / {e1, e2}`) forks, with an 11-step trace (TLC README).
- The lock rule carries the one-round argument across rounds only as far as these runs reach.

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

## 5. The witness fence (P5 changes 17 to 32)

**5.1 Watermark.** A witness stores, per validator key, the tuple
`(h, seq, mr, lr, lv, digest)`:
- height;
- sequence number of signing operations;
- highest round;
- lock round and lock value;
- SHA-256 of the exact operation, under a versioned prefix. A vote's digest covers its signed
  bytes; an advance's covers (height left, value committed, next epoch).

**5.2 Witness storage rule (changes 20, 24).** A request is stored iff:
- `h ≥ h_held` and `seq ≥ seq_held`, and
- if `(h, seq) = (h_held, seq_held)`, the whole tuple is equal. An equal tuple is a replay and
  is answered; anything else is refused.

**5.3 One operation per sequence number (Argued, tested).**
- Two sets of 3 witnesses out of 4 share 2. With at most one faulty witness, one of those 2 is
  honest, and by §5.2 an honest witness backs only one digest per `(h, seq)`.
- So two live copies of a signer cannot both be backed for different operations at the same
  `(h, seq)`. Change 24, `limits_probe.py`.

**5.4 Durable request and return on three receipts (changes 25, 26) (Argued, tested).**
- The request is journalled before any witness is asked, and resumed unchanged after a crash.
- A request returns once 3 receipts state exactly it.
- Crash matrix: 826 SIGKILL stops, 0 anomalies.

**5.5 Start-up continuity decision (changes 23, 27, 30, 32). Implemented, Argued and tested
(`test_p5_liveness.py`, `test_p5_registration.py`, crash matrix); not model-checked.** Let
`fits` be the signer's recorded state and its journalled request. Query every witness. Then:
- `same` = the number of answers holding a state in `fits`;
- `behind` = the answers holding an older state, not "nothing";
- `silent` = the witnesses with no usable answer.

The replay (change 27, narrowed by change 32):
- The replay needs a recorded operation (a non-empty digest). A fresh, unregistered database has
  none and sends nothing.
- If `same < t`, `behind ≠ ∅` and `same ≥ t − 1`, send the last recorded operation to the
  witnesses that are behind. Each one that answers with a receipt for it adds 1 to `same`. Each
  one that was sent it and gave no receipt is counted as silent.
- If `same < t − 1`, send nothing; `held_back = |behind|`.

The decision:

```
start        iff  same ≥ t
mismatch     iff  same + silent + (held_back if same + silent ≥ t − 1 else 0) < t     (final: quarantine)
undecided    otherwise                                                                 (retry every base timeout)
```

A witness that holds nothing for the key is never written to at start-up.

**5.6 Lemma 3: a stale copy cannot start with at most one faulty witness (Argued).**
- Let `N` be the key's latest backed operation. A copy is stale when its `fits` (its recorded
  state and any journalled request) do not contain `N`; call its recorded state `k < N`.
- `N` was backed by at least 3 witnesses, so at least 2 honest witnesses hold `≥ N`. Honest
  witnesses never go back (§5.2), so they neither hold `k` nor are behind it.
- At most 2 witnesses remain: the faulty one and at most one honest witness older than `N`.
  So `same + brought_up ≤ 2 < t`.
- This holds with or without the replay.

**5.7 What change 32 adds, for two or more faults (Argued, tested).**
- A replay now needs two witnesses that already hold the copy's exact state. So witnesses put
  back to any older state they once held no longer make up a stale copy's shortfall. These
  include restored backups, and wiped witnesses that a second copy's late registration wrote
  to.
- The registration race (shown on 26a2cc2, `registration_race_probe.py`) is closed.
- The restored-backup case with a lying third witness is now refused.
- **Remaining:** two witnesses restored to EXACTLY the stale state hold it (`same = 2`), and
  then one more witness completes three. That witness is either one that agrees with
  everything (3 faulty) or an honest witness that is behind the stale state (2 faulty plus 1
  honest-behind). A unit check records the first. The model of §5.9 reproduces it, and finds two
  more cases of the same residual, also with two faulty witnesses:
  - a copy taken at the registration state starts with three holders and no replay, once a
    stray registration puts that exact state back on two wiped witnesses;
  - two live copies at once with two witnesses that forget break the 3-of-4 overlap itself.
- **Cost, also with two faulty witnesses only.** An honest, up-to-date validator now waits if it
  has one holder, two witnesses behind and one silent. It is quarantined (final) if it has one
  holder, two behind and the fourth holding nothing or another state; it used to start in both
  cases. In that situation it cannot tell itself from a stale copy. With at most one faulty
  witness nothing changes, because its last operation is held by at least two witnesses.
  Three existing test methods changed expectation for this, each with its reason in the test.

**5.8 Bootstrap registration (change 30) (Argued, tested).**
- A fresh database first queries all four witnesses. It writes nothing unless each holds
  nothing or exactly `(0, 0, −1, −1, Nil, G_key)`. Any other state is a final refusal; a
  silent witness means undecided.
- It then needs all 4 receipts.
- **Consequence:** an honest witness of a registered key never holds "nothing". One that never
  received a request holds `G_key`, an older state, and §5.5 brings it up once two hold the
  state.
- The accepted restart wait and its sibling case are closed for registered keys. Crash matrix
  with registration: 826 stops, 0 anomalies, 0 waits.
- **Cost:** a new key cannot start while any witness is down.

**5.9 Model-checked (O1, `formal/witness_fence/`, TLC 1.7.4, 2026-11-25).**
`WitnessFence.tla` models one key, four witnesses with threshold 3, and the witness storage rule
of changes 20 and 24. It has:
- two signer copies, which may be a clone, a second live copy or a fresh database, and may
  crash and restart;
- delivery that is late or lost;
- liars, wipes and restores as faults;
- the §5.5 decision with a switch for the replay rule, and query-first registration.

The property is one operation per sequence number across all copies. Results, each with its
config:
- **One faulty witness** (lying; or wiped and restored at will), every copy behaviour, one
  operation per copy: **safe, complete** (1,680,554 and 8,308,268 distinct states). The old
  replay rule gives the same counts, as Lemma 3 says. At two operations only the lying witness
  has been run: no violation in 60.9 million states, **not complete**.
- **The registration race:** change 27 as first written is violated with a 25-state trace that
  is the race of `registration_race_probe.py`. Change 32 is **safe, complete** in the same
  configuration (718,999 states). That configuration is the probe's: the second copy replaces
  the first (single live), the clone is taken after the first operation, no crash or resend.
- **The residuals of §5.7:** violated, as expected (16-, 20-, 15- and 17-state traces).
- **No digest binding** (a negative control for change 24): violated, 13-state trace.

The model's correspondence to the code rests on reading, and liveness is not modelled.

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

---

## 7. Cryptography

**7.1 Ed25519 (RFC 8032).**
- Signatures are deterministic, and verification requires `S < L` (canonical scalar), where
  `L = 2^252 + 27742317777372353535851937790883648493`.
- Two backends give identical bytes (Measured: RFC 8032 tests 1 to 3, 200 derived keys, S + L
  refused): the pure-Python reference, and libcrypto through ctypes (change 31; constant-time
  per OpenSSL's claim).
- Not checked: agreement of the two backends on non-canonical point encodings (see O12).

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
  - Ledger rows c057 to c061; `cpc-uploads-2026-11-25-assessment.md`.

---

## 10. Open items

Each item gives what is missing and what would close it (the acceptance criterion). The
owner column names who must act: the owner, someone at an external site, or engineering work
in this repository.

| ID | Open item | Acceptance criterion | Needs |
|---|---|---|---|
| O1 | **Done in part (2026-11-25).** `formal/witness_fence/` (§5.9): safe and complete with one faulty witness of any kind at one operation; at two operations bounded only | Remaining: a complete run at two operations per copy (more cores or a further sound reduction); a refinement argument from the code to the model | engineering |
| O2 | No liveness proof or model for P5 | A TLA+ liveness property (eventual commit) under weak fairness after GST, checked for MaxRound ≤ 2 at 4 × 4 (1 faulty per axis); or a TLAPS proof | engineering |
| O3 | Regimes 1 and 2 at MaxRound = 2 are incomplete (§2.4) | Complete TLC runs: more cores or time, or a further sound reduction validated as in the TLC README | engineering (compute) |
| O4 | Withdrawal certificate not chosen; three rounds at 4 + 1 and 4 × 4 incomplete; not in the testnet | Owner chooses (recommended: `both`). Complete TLC at 3 rounds (4 + 1). Implementation in P5 with a failing test first. Crash matrix and campaigns stay green | owner, then engineering |
| O5 | Exact restored backups (§5.7 residual) | An authenticated monotonic anchor per witness (hardware counter or quorum-signed high-water mark) that a restore cannot roll back. Test: 2 witnesses restored to exactly the stale state, plus a liar or an honest-behind witness, are refused | owner (design), engineering |
| O6 | **Done (change 34, 2026-11-25).** A request that two distinct witnesses refuse as `conflicting_equal_sequence_advance` halts the signer and the node (exit code 4, `DUPLICATE_SIGNER_HALT`); one refusal does not. `test_p5_duplicate_signer.py` | Remaining: nothing for detection. Recovery stays an operator's act (remove one copy) | — |
| O7 | Witnesses are not independent; gate G2 | 4 witnesses on 4 hosts under separate operators; testnet across at least 2 machines with real WAN delay; all campaigns pass | external site |
| O8 | Missing artifacts: `--require-all-four` exits 3 | The SIGKILL/mTLS suite, the multi-height/HSM suite, the TLAPS stack with logs, the P5 matrix runner and the P6 manifest builder are supplied and pass through `ingest-drop`; then the command exits 0 | owner (supply) |
| O9 | No TLAPS proof is checked here. An uploaded `tlapm` log (`tlapm_unfolded_refinement_nofp.txt`, supplied in the session of 2026-11-25 and not in the repository) reports "All 246 obligations proved" for files whose hashes do not match this repository's; claim c046 records the earlier P6 manifest's 6,420 |  The `.tla` sources whose hashes match the log are supplied; `tlapm --nofp` is re-run here | owner (supply) |
| O10 | Late-lock gap (RoF §5.1, end) | A failing timing check first; then a wait before proposing or leaving a round, or a re-send of the lock certificate | engineering |
| O11 | **Done (change 33, 2026-11-25).** One pinned TLS connection per peer: C1 p50 607–673 ms before, 325–392 ms after. The A/B re-run with a k = 4 arm (90 runs): no adaptive arm significantly different from fixed (smallest p = 0.3095) | Remaining: a multi-host measurement (O7) | — |
| O12 | The two Ed25519 backends are not compared on non-canonical encodings | A vector set of non-canonical R and A values, with both backends agreeing or the difference documented; one backend pinned per deployment | engineering |
| O13 | Availability omits repair times and the fence's own term | A continuous-time Markov model with failure and repair rates per axis, the fence term (3 of 4) included; exact steady state | engineering |
| O14 | Witness ADVANCE requests are authenticated by TLS pin only (D5) | Requests signed with the validator key as in rev 3; a negative control | engineering |
| O15 | Per-axis threshold signatures (from the CPC review); optional | If adopted: a commit certificate carries one aggregate signature per axis from a vetted library; a verifier accepts it iff the signer set holds at least Q_A of axis A, and refuses forged, duplicate and short sets (negative controls); the certificate byte size and latency are measured against the current 6+ Ed25519 signatures. It needs a dependency outside the stdlib-only suites | owner (decision) |
| O16 | Deployment rule from §6 | Written deployment requirement: axes as independent trust domains, each axis spread over crash domains | owner |
