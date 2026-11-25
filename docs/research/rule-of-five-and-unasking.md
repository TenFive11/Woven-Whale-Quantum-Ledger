# Rule of five, mu and unasking: formulas, proofs and measurements

Dates: 2026-11-23 and 2026-11-24. Everything below was computed, model-checked or measured in this repository on those dates.

Each statement carries one label:

| Label | Meaning |
|-------|---------|
| **Proved** | A proof is given here. |
| **Derived** | Follows by calculation from the stated assumptions; argued, not machine-checked. |
| **Model-checked** | A TLC result, with its config and state count. |
| **Measured (testnet)** | Real validator and witness processes on loopback. |
| **Measured (model)** | Exact enumeration or seeded simulation of a model whose assumptions are stated. |
| **Measured (trace)** | Counts from this repository's local finish-gate trace file. |
| **Refuted** | A claim made during this work that review or TLC showed to be false. Kept so it is not made again. |

Code: `probes/rule-of-five/` next to this file (the models, the exact checks, and `review_numbers.py` for figures that came out of review), `formal/formal_p2_corrected/WovenP2_Unask.tla` and `WovenP2_LocalCap.tla`, and `verification/test_p5_hidden_lock.py`. Section 11 lists the commands. Three figures reported in review have no script here; they are marked "not reproduced" where they appear (sections 2.9 and 6.3).

The document was itself reviewed line by line after it was written. That review confirmed the formulas and tables, and found errors in the liveness argument of section 5, in the timeout cost of section 4, and in several statements stronger than their evidence. They are corrected below, and the claims that fell are kept as "Refuted".

## 1. The questions

1. "If a mutually beneficial relationship cannot be established in 5 moves, it is not profitable for either side." Is that a law? Should attempts be capped at 5?
2. Mu, read as "unask the question": can a question be withdrawn in the weave, as opposed to answered?

Short answers:

- Five is a parameter, not a law. The best cap depends on the stakes and on what is believed about the odds (section 2). Five is a natural amount of evidence in one sense: five outcomes of a fair coin, in a direction named in advance, are the shortest run significant at 5% (section 3).
- A cap that each validator applies on its own count breaks Agreement (section 6). A withdrawal has to be decided like any other value.
- A decided withdrawal that overrides locks is safe when it carries proof that every earlier round failed. Which proof is enough depends on the fault bound (section 8).

## 2. The rule of five as a stopping rule

### 2.1 Model

Two parties make moves. Each move establishes the relationship with the same unknown probability `p`, with prior `p ~ Beta(a, b)`. A party pays `c` per move and gains `S` once the relationship exists. No discounting.

```
F(k)   = P(the first k moves all fail)        = prod_{j=0}^{k-1} (b + j) / (a + b + j)
h(k)   = P(move k+1 succeeds | k failures)    = a / (a + b + k)          (posterior is Beta(a, b + k))
Net(K) = (S/c) * (1 - F(K)) - sum_{k=0}^{K-1} F(k)                       (cap K, in units of c)
```

A cap `K` means "stop after `K` failed moves".

### 2.2 Every stopping rule is a cap. **Proved**

The only thing observed is success or failure of each move, and the first success ends the process. So after `n` moves the only history at which a decision is taken is "n failures". A deterministic rule is fixed, as far as outcomes go, by the first `n` at which it stops: a cap `K` in `{0, 1, 2, ..., infinity}`. A randomised rule that continues with probability `q_n` after `n` failures, independently of `p`, is a mixture of caps: weight `(1 - q_K) * prod_{n<K} q_n` on each finite cap `K`, and the remaining weight `prod_n q_n` on never stopping. Its payoff is the same mixture of `Net(K)`, so it cannot beat the best cap.

### 2.3 The best cap. **Proved**

```
Net(K+1) - Net(K) = F(K) * g(K),     g(K) = (S/c) * a / (a + b + K) - 1
```

Proof. `Net(K+1) - Net(K) = (S/c) (F(K) - F(K+1)) - F(K)`, and `F(K) - F(K+1) = F(K) (1 - (b+K)/(a+b+K)) = F(K) * a/(a+b+K)`.

`F(K) > 0` and `g` is strictly decreasing in `K` with limit `-1`. So the increments are positive up to the first `K` with `g(K) <= 0` and negative after it: `Net` has a single peak. The one-step rule "make another move while its expected value is positive" is therefore exactly optimal, not merely short-sighted: a failure only lowers the posterior and a success ends the problem, so waiting has no option value.

```
K* = max(0, ceil(a * S/c - a - b))                 (stop when the next move is worth <= 0)
K* = 5   exactly when   (4 + a + b)/a < S/c <= (5 + a + b)/a
```

| Prior | Cap is exactly 5 when |
|-------|----------------------|
| Beta(1, 1), uniform | 6 < S/c <= 7 |
| Beta(1, 3), pessimistic | 8 < S/c <= 9 |
| Beta(3, 1), optimistic | 8/3 < S/c <= 3 |
| Beta(1/2, 1/2) | 10 < S/c <= 12 |

At the right end of each interval caps 5 and 6 tie; at the left end 4 and 5 tie.

Uniform prior, exact (**Measured (model)**, `rule_of_five_model.py` part A, reproduced independently in review):

| S/c | Best cap | Net at best cap | Net at cap 5 | Lost by using 5 |
|----:|---------:|----------------:|-------------:|----------------:|
| 3 | 1 | 0.500 | 0.217 | 0.283 |
| 5 | 3 | 1.917 | 1.883 | 0.033 |
| 7 | 5 | 3.550 | 3.550 | 0.000 |
| 10 | 8 | 6.171 | 6.050 | 0.121 |
| 20 | 18 | 15.452 | 14.383 | 1.069 |
| 50 | 48 | 44.521 | 39.383 | 5.137 |

### 2.4 Uniform prior in closed form. **Proved**

```
F(k) = 1/(k+1)
P(first success at move k)         = 1/k - 1/(k+1) = 1/(k(k+1))      -> 1/2, 1/6, 1/12, 1/20, 1/30, 1/42
P(established within K moves)      = K/(K+1)                          -> 5/6 for K = 5
P(move 6 succeeds | 5 failures)    = 1/7
E[moves made under cap K]          = H_K = 1 + 1/2 + ... + 1/K        -> 137/60 = 2.283 for K = 5
```

### 2.5 With no cap. **Proved**; one claim **Refuted**

`E[moves with no cap] = sum_k F(k) = E[1/p]`, which is `(a + b - 1)/(a - 1)` for `a > 1` and infinite for `a <= 1`.

Refuted: "some cap is always needed". It holds for `a <= 1` (including the uniform prior, where the expected number of moves is the harmonic series). For the optimistic prior Beta(3, 1) the no-cap expectation is 3/2 moves; the best cap beats never stopping by at most 0.018c for every S/c from 3 to 50; and `Net(no cap) - Net(5) = (S/c)/56 - 1/14`, so never stopping beats a cap of five exactly when S/c > 4 (`review_numbers.py`). The model script prints the "some cap is needed" sentence for the uniform prior only.

### 2.6 A different belief makes five robust. **Derived**, checked in review

Suppose the relationship is workable with probability `pi`, in which case each move succeeds with a known `p0`, and otherwise it never succeeds.

```
P(workable | k failures) = pi (1-p0)^k / (pi (1-p0)^k + 1 - pi)
move k+1 is worth making  iff  P(workable | k failures) * p0 * S > c
```

With `pi = p0 = 1/2`: `P(workable | k failures) = 1/(1 + 2^k)`, move `k+1` is worth making iff `S/c > 2 (1 + 2^k)`, so the cap is exactly 5 for `34 < S/c <= 66`, and after five failures the relationship is workable with probability 1/33. Under this belief the rule as worded holds for both parties whenever both have `S/c <= 66`. Caps grow with the logarithm of the stakes here, where under a Beta prior they grow in proportion to them.

### 2.7 "For either side". **Refuted**

Party `i` continues while `(S_i/c_i) * h(k) > 1`, so the relationship lasts `min_i K*_i` moves. Counter-example under the uniform prior: `S_1/c_1 = 20` and `S_2/c_2 = 5` give caps 18 and 3. When party 2 stops, one more move is still worth `20/5 - 1 = +3c` to party 1. What the model supports is "not profitable for at least one side, which ends it for both". With equal costs the pair's joint cap is `ceil((S_1 + S_2)/(c_1 + c_2) - 2) = 11`.

### 2.8 Two limiting cases

- **Proved.** Known `p` (no learning), with constant cost and prize: `Net(K) = (pS/c - 1)(1 - (1-p)^K)/p` is monotone in `K`, so the best cap is 0 or unlimited. In this model a finite cap is rational only when failures are evidence. A rising cost or a shrinking prize gives a finite cap even with a known `p` (section 2.9, and check B2 in `exact_checks.py`).
- **Derived.** Bargaining with discount factor `delta` and complete information (Rubinstein's alternating-offers result, cited from memory, not fetched; part C of `exact_checks.py` checks immediate agreement by backward induction): agreement is immediate, so "five moves" never arises. Five rounds of delay leave `delta^5` of the surplus: at least half is destroyed iff `delta <= 2^(-1/5) = 0.8706`, at least 90% iff `delta <= 10^(-1/5) = 0.6310`.

### 2.9 Assumptions that move the answer (from review). **Measured (model)**, `review_numbers.py`; the first row is not reproduced

| Change to the model | Effect on a cap near five |
|---------------------|---------------------------|
| Each failure teaches something (success chance rises with moves) | Too short. Review reported best caps of 10 to 13 at S/c = 7; the model behind that figure was not recorded, so it is not reproduced here. |
| The window closes (prize `S * rho^k` after `k` failures) | Better: cap is 5 for `6/rho^4 < S/c <= 7/rho^5`, e.g. 14.65 to 21.36 at rho = 0.8. |
| N distinct approaches, one works, failures eliminate | All-or-nothing: a cap of five is never the single best for N = 6 to 14. |
| Discounting per move, cost and prize alike | The best cap does not move; the cost of using five shrinks (from 1.069 to 0.508 at S/c = 20 and a discount of 0.9). |

## 3. Five as an amount of evidence

- **Proved.** `2^-5 = 1/32 = 0.03125 < 0.05 < 2^-4`. Five outcomes of a fair coin in a direction named in advance (one-sided) are the shortest run significant at 5%; seven at 1%; ten at 0.1%. Outcomes that merely agree with each other need 6, 8 and 11: five that agree have probability 1/16.
- **Derived.** With the calibrator `e = p^(-1/2)/2` applied to a conformal p-value, which is at least `1/(N+1)` for a reference of `N` rows, an e-value is at most `B = sqrt(N+1)/2`. The count below depends on that calibrator: with `B = sqrt(N+1)` it is 4 for `N = 79`. Reaching `1/alpha` needs at least `ceil(ln(1/alpha)/ln(B))` consecutive maximal values: 5 for `N = 79, alpha = 0.001` (`B = 4.472`, `B^4 = 400 < 1000 <= B^5 = 1788.9`), 3 for `N = 1264`. It is 5 exactly for `N` in `[63, 125]`.
- **Measured (model)** (`probes/rule-of-five/exact_checks.py`). Wald's sequential test at error rates 0.05 needs on average 15.79 / 13.81 observations to separate success rates 0.5 and 0.8, 8.58 / 6.54 for 0.5 and 0.9, and 63/13 = 4.85 for 0.2 and 0.8.

Everywhere else in this document five is an accident of parameters.

## 4. Quorum arithmetic of the weave

Per axis, with `n` validators: `f = floor((n-1)/3)`, quorum `Q = n - f`.

**Proved.** Two quorums share at least `2Q - n` validators. If two quorums sign different values, every shared validator signed both and is Byzantine. So two conflicting quorums cannot both form with at most `b_safe = 2Q - n - 1` Byzantine validators, and can with `2Q - n`. A quorum of live validators exists with up to `b_live = n - Q = f` silent.

| n | f | Q | least overlap | b_safe | b_live |
|--:|--:|--:|--:|--:|--:|
| 3 | 0 | 3 | 3 | 2 | 0 |
| 4 | 1 | 3 | 2 | 1 | 1 |
| 5 | 1 | 4 | 3 | 2 | 1 |
| 6 | 1 | 5 | 4 | 3 | 1 |
| 7 | 2 | 5 | 3 | 2 | 2 |
| 8 | 2 | 6 | 4 | 3 | 2 |
| 9 | 2 | 7 | 5 | 4 | 2 |
| 10 | 3 | 7 | 4 | 3 | 3 |

So a fifth validator on an axis ("4 of 5") buys safety margin against conflicting quorums (two double-signers instead of one) and no extra liveness. That is the quorum-intersection bound only: no model or test here has five validators on an axis.

**Product rule. Proved for certificates of one round.** A woven certificate needs `Q_W` on Warp and `Q_E` on Weft. Two conflicting certificates in the same round need conflicting quorums on both axes, hence more than `b_safe` Byzantine validators on Warp and on Weft. Safety is disjunctive (one sound axis is enough); liveness is conjunctive (one silent-heavy axis stops progress). Across rounds a fork at 4 x 4 also needs at least 2 Byzantine validators on each axis, but that rests on the lock rule as well, and is **model-checked** completely only for `MaxRound` 0 and 1 (the regimes in `formal/tlc/README.md`).

**Proposer rotation. Measured (model), exhaustive.** The proposer of `(height, round)` is `v[(height + round) mod 2n]` with `v = warp ++ weft`. With at most `f` faulty validators per axis the longest run of consecutive faulty proposers is `f_W + f_E`: 2 at 4 x 4 and 5 x 5, 4 at 7 x 7. So more than 2 failed rounds (4 x 4) or more than 4 (7 x 7) cannot come from silent faulty proposers alone.

Refuted: "five failed rounds cannot come from tolerated faults". The bound is for silent proposers. A planted lock (section 5) kept a 4 x 4 height uncommitted for 25 rounds with one faulty validator per axis.

**Timeouts. Proved** (the sum); corrected after review. The step timeout in round `r` is `T(r) = base (1 + r/2)`. A failed round costs one step timeout when the proposal arrived (the validator prevotes on receipt and waits out the prevote step) and two when it did not. So rounds `0..R` cost between half of and the whole of

```
sum_{r=0}^{R} 2 base (1 + r/2) = base (R+1)(R+4)/2
```

Five rounds cost 10 to 20 base timeouts (2.5 to 5 s at base 0.25 s); a 50-round expiry costs 662.5 to 1325. The measured runs of section 5 lie inside the range: 13 rounds in 22 s including start-up (13 to 26 s), 25 rounds in 72 s (44 to 87.5 s).

Refuted: "a failed round costs two step timeouts", stated here as proved in the first version. It is the upper bound.

## 5. Stalls under one Byzantine validator per axis, and their fixes. **Measured (testnet)**

`verification/test_p5_hidden_lock.py` runs the real witness and validator processes and plays one Byzantine validator per axis (w2 and e1) with their own certificates and keys. Every scenario below was run against the testnet before its fix and failed there. Four of them came out of a contract review of the first fixes and its re-review, which is why changes 12 and 14 were corrected and change 16 added.

### 5.1 Planted locks

Planting a lock. In a round it leads, a Byzantine validator sends a validly signed proposal for its own value to two honest Warp and two honest Weft validators, and the pair sends its two prevotes to one of them only. That validator alone sees 3 + 3 prevotes, precommits and locks. No double-signing is needed.

| Scenario | Before | After change 9 | After 9 and 10 | After 9 to 11 |
|----------|--------|----------------|----------------|---------------|
| One lock (round 0, on e4) | No commit in 22 s and 13 rounds; 72 s and 25 rounds in a review run | Commits in round 6, e4's proposer round | Same | Commits in round 1 or 2 (local runs) |
| Two locks on different values (rounds 0 and 3, on e4 and e3) | No commit | No commit | Commits in round 5, e3's proposer round, on e3's value | Commits in round 1 or 2, before the second lock can be planted |
| Alternating re-locks (below) | not run | not run | No commit in 44 s and 14 rounds (step timeouts doubled) | Commits in round 1 or 2 |
| Controls (pair silent; proposal without the pair's prevotes) | Commit | Commit | Commit | Commit |

Why the first one stalled. The scheduled value got 3 Warp and at most 2 Weft prevotes in every round led by an honest, unlocked proposer (quorum 3 + 3), and the locked value got only its holder's vote. The holder neither voted nor timed out on a proposal it had to refuse, moved on only by round skip, and so reached its own proposer round after the others had prevoted Nil.

- Change 9: a validator that may not prevote a proposal prevotes Nil at once (the Tendermint rule "else prevote nil"). The signer checks that the proposal is valid and that the lock rule refuses it.
- Change 10: a locked proposer attaches the prevote certificate behind its lock, so validators locked earlier on another value may vote for it.

The alternating schedule (**Derived** in review from a round-level model of the lock rules, then **Measured (testnet)**). After the round-0 lock on e4 (value X), the pair shows one prevote at a time to one validator. `V` is the value honest proposers are given.

- Round 1, honest proposer, `V`: e4 refuses, so the honest Weft prevotes are one short. e1's prevote goes to w1 alone; w1 locks `V`.
- Round 6, e4's turn, X with the round-0 certificate: w1 refuses, because its round-1 lock is newer than the proof. w2's prevote goes to e4 alone; e4 locks X again, in round 6.
- Round 7, w1's turn, `V` with the round-1 certificate: e4 refuses, because its round-6 lock is newer. e1's prevote goes to w1 alone; w1 locks `V` again, in round 7.

Each holder's proof is always older than the other's lock, so three prevotes every 8 rounds keep the height open. On the testnet with changes 9 and 10: no commit in 14 rounds, e4 locked on X in rounds 0 and 6, w1 on `V` in rounds 1 and 7.

- Change 11: the prevote certificate behind a lock is relayed, and an honest proposer proposes the value of the newest certificate it knows. A validator that locks attaches the certificate to its precommit; every node keeps the newest certificate it has verified for the open height, from a precommit or from a proposal that carries one as proof. Knowing a certificate never locks a validator, and no signer voting rule changed. (A first version also re-sent the held certificate on every 0.2 s tick. That was a fifth of all messages and cost rounds, so it was removed.)

**Lemma 5.1 (one certified value per round). Proved.** If at least one axis is within its bound, at most one value has a prevote product quorum in a round. Proof: two such quorums overlap on the sound axis in at least `2Q - n >= f + 1` validators, one of them honest, and an honest validator prevotes once per round.

Hence honest locks at a height are ordered by round, and two locks from the same round are on the same value.

**Claim 5.2. Derived, not model-checked.** Let `H` be honest and hold the lock with the highest round `r_H`, on value `v`, and let `rho` be `H`'s next proposer round. Suppose no honest validator acquires a lock in a round after `r_H` and before `rho` (planted, or formed in an honest-led round by a prevote shown to one validator); `H` enters `rho` in time to propose; every honest validator accepts `v` as a valid value; no validator crashes and restarts in between; the network is timely in `rho`; and at most `f` validators per axis are faulty. Then `v` commits in `rho`. Argument: `H` proposes `v` with `valid_round = r_H` and its certificate. A validator locked on another value at `r' <= r_H` is released by the proof rule (`r' <= r_H < rho`); the others may vote anyway. All `n - f` honest validators per axis prevote `v`, which is a quorum, and then precommit.

**Claim 5.3. Derived, not model-checked; narrowed after review.** A proposal without proof can be prevoted only by validators that are unlocked or locked on its value, and a new value needs `Q - f` such honest validators per axis (2 at 4 x 4). So at most three different values can be locked at one height through proposals that carry no proof.

Refuted: "at most three locks can be planted at one height, so 5.2 and 5.3 bound the stall", the first version of 5.3. A proposal may carry a proof; a holder can be locked again on the same value in a later round; and a lock also forms in an honest-led round whenever one honest validator on an axis refuses the proposal and the Byzantine validator on that axis shows its prevote to one validator. Lock rounds can be refreshed without limit, which is the alternating schedule.

**Claim 5.4 (with change 11). Derived, not model-checked.** Suppose that when an honest proposer `P` proposes in round `rho` it has received the certificate behind every lock an honest validator holds; the network is timely in `rho`; every honest validator accepts the proposed value as valid; and at most `f` validators per axis are faulty. Then the height commits in `rho`. Argument: `P` proposes the value of the newest certificate it knows, from round `r*`, with that certificate. Every honest lock is from a round `<= r*`; a holder locked on another value is released by the proof rule, and by Lemma 5.1 honest locks from round `r*` itself are on the proposed value. All `n - f` honest validators per axis prevote, which is a quorum, and precommit.

What stays open (**Derived**; its harmless form **Measured (testnet)**). The first hypothesis of 5.4 fails when a lock is taken so late in a round that its certificate reaches the next proposer after that proposer has proposed. That round then fails. A Byzantine validator that times one prevote into the gap in every round could still hold a height open; this needs timing, where the alternating schedule needed none, but it is not excluded. The gap opens without an adversary too: in the final local runs the first proposal carrying a certificate from another honest proposer came in round 1 in 9 of 9 lock scenarios on 2 CPUs, where timeouts are doubled, and in round 1 in 9 of 9 on 4 CPUs, where the step timeout is 0.25 s. The heights still committed, in round 1. The certificate is also sent only once, with the precommit, and a failed send is not repeated, so a proposer can miss it without the lock being late. Closing it needs a wait before proposing, or before leaving a round, that outlasts the relay, which is the job of the precommit timeout in the published Tendermint algorithm. Not done.

### 5.2 Messages no node should act on

Found while reading the code for change 11. Each row is one Byzantine validator (w2) sending the message to every honest validator, or in the last row to every witness. With w2 silent as the proposer of round 0, round 1 is the earliest possible commit; it was the commit round in every local run.

| Message | Before | After changes 12 to 14 |
|---------|--------|-------------------------|
| JSON that is not the expected object | All six honest validator processes exit (uncaught exception in the node loop) | Dropped and counted; the height commits |
| JSON's `Infinity` where a whole number belongs (found in the review of change 12) | All six exit: `OverflowError`, which the first version of change 12 did not catch | Dropped and counted; the height commits |
| A proposal with w2's valid signature, in the round w2 leads, whose value is a list | All six exit while storing their prevote | Refused as a proposal; the height commits |
| The same with a 5,000-character value (found in the review of change 14) | No commit: five validators prevote it, and the witnesses refuse a lock value that long, so nobody can precommit or move on | Refused as a proposal: a value must fit what a witness stores; the height commits |
| The same with a value that is not UTF-8 text, an unpaired surrogate (found in the re-review) | All six exit while storing their prevote | Refused as a proposal: the limit is on UTF-8 bytes; the height commits |
| Prevotes with w2's valid signature, signed for another domain | No commit: every honest validator builds its prevote certificate from all stored votes, the certificate fails as a whole, and nobody precommits | Never stored; the height commits |
| Precommits of that kind, and votes of a kind that does not exist | No commit: all six halt fail-closed when their commit certificate fails | Never stored; the height commits |
| To every witness: a request about w2's own key with a height of 10^30 | The INSERT fails inside a transaction on the witness's one database connection and leaves it open; every later request from every validator fails; all six validators exit at their next Nil vote ("witness quorum failed: 0 < 3") | Refused before the database is touched; the height commits |

- Change 12: a peer message is dropped and counted, whatever it raises while it is parsed or checked, instead of ending the process; a proposal value must be UTF-8 text of at most 4,096 bytes, which is what a witness will store. The scenarios and the campaigns assert the counter is zero when no such message is sent, so the wide net cannot hide a mishandled well-formed message there.
- Change 13: a vote is stored only if it could stand in a certificate: field types, kind, pinned epoch, that roster's domain, signer on the roster.
- Change 14: a witness stores a request only if its database can hold it, and rolls back if a statement fails.

### 5.3 A witness outage

Not an attack. Two of the four witnesses are stopped when height 1 opens and restarted 1.5 s later; in between nobody can sign, because an attestation needs three.

| | Before | After change 16 |
|---|--------|-----------------|
| Two of four witnesses down for 1.5 s | All six validators exit at their next Nil vote ("witness quorum failed: 2 < 3"). With only that caught, validators that were advancing height when the outage began halted fail-closed for good. | Every validator waits and retries; the height commits once the witnesses are back |

- Change 16: a witness shortfall is its own kind of refusal. The node waits one base timeout and asks again, whether for a Nil vote, a vote for a value or the height advance. Any other refusal of a height advance still halts the validator.

The same exit was seen once with all four witnesses running, on a machine busy with three testnets at once. What is asked again is the same request, unchanged (change 17). A request the witnesses did not back stays pending in the signer, and the signer signs nothing else until it is backed, so a witness that already recorded it sees a replay and never a second request under one sequence number. When it is backed, the vote is signed as first asked. A first version of change 17 instead gave every attempt a sequence number of its own; it was pushed and then withdrawn the same day, because failed attempts gained numbers and a stale copy of a signer's database passed the witnesses after as many shortfalls as it was behind (shown with eight: the copy then signed a prevote for a value where the original had signed Nil). The sequence number is again the next signed slot's, which only a signature spends. As first written the pending request lived in memory only, and the request for a prevote did not carry the vote's value. Subsection 5.4 closes both.

Three adversarial reviews of that repair (2026-11-24) then found eight more defects in the signer, the witness, the witness client and the start-up path. Each is in the supplied file too, and each was shown with a failing check or script before its fix (changes 20 to 23).

| | Before | After |
|---|--------|-------|
| A copy of a signer database three signatures behind asks for the height advance first | Accepted: a witness compared height and sequence number as a pair, height first, so a higher height excused any number. Both copies then signed at the new height, and one key released a precommit for a value and a precommit for Nil in one round, every request answered ok by all four witnesses | Change 20: a witness never lets a key's sequence number go down. A copy two or more signatures behind is refused in every vote and every advance; a copy exactly one behind is refused unless its request equals the last one recorded (since change 24: unless it asks for the very same vote or advance) |
| A caller asks one signer in the order round 0, round 1, round 0 | The signer prevoted V, prevoted W, then precommitted and locked V in round 0. Seven signers led that way, with one Byzantine proposer, produced commit certificates for two values at one height | Change 21: no new vote in a round below one already voted in. The node loop does not ask in that order (by reading); the rule is the spec's `Inv_PrevoteRespectsPriorPrecommit` and is now the signer's to keep |
| A second process opens the same signer database through a symbolic or a hard link | It got past the process lock, which was on a file named after the path, precommitted another value with no unlock proof, and the witnesses accepted it | Change 22: the lock is also taken on the database file itself |
| One witness answers `[]` or `null`, or sends a number where its signature belongs | The validator process ended although three healthy witnesses had backed the request, and it was quarantined at every later start | Change 23: a reply that cannot be read as that witness's signed receipt counts as silence |
| Two of four witnesses are down when the validators start | Every validator ended with exit code 3 and nothing restarted it (all six, on real processes) | Change 23: too few answers decide nothing. The validator waits and opens its signer again every base timeout; a check that was decided as a mismatch is still final |
| Two witnesses hold a validator's state, one is behind and one is silent when it starts | Called a mismatch: the validator ended with exit code 3, although the silent witness may hold the state (real processes; the first form of change 23 still did this) | Change 23: a mismatch only if three could not be reached even with every silent witness. Here nothing was decided and the validator waited: on real processes it was still running after 20 s, where it used to exit in 0.3 s. Since change 27 (section 5.4) the witness that is behind is sent the signer's last recorded operation again, and the check is decided |
| One witness sends its reply a byte a second | Every request waited for it: 0 votes in 10 s on a real validator process; by the code, for as long as 65,536 bytes take | Change 23: one exchange with a witness (connect, handshake, request, reply) has 1.5 s in all. In the same run the validator signed 5 votes in 10 s |
| One witness answers with a validly signed receipt for another request, key or lock | Counted as backing the request | Change 23: a receipt counts only if it names the witness that signed it and states exactly the request that was sent |

Two smaller repairs came out of the same reviews: the signature for a vote is made only after the witnesses have backed its request (before, it was computed first and held in memory), and a request stays pending until its result is recorded, so a failure while recording cannot be followed by a different request.

### 5.4 The witness fence: one operation per sequence number, a durable request, three receipts

An independent review of the code at commit `b30f8f2` (2026-11-24) named three limits that changes 20 to 23 had left open and recorded. Each was shown first on that code (`docs/research/probes/fence-limits/`, with the output before and after), then closed. A review of those three changes then found two more defects, the last two rows.

| | At `b30f8f2` | After |
|---|--------|-------|
| Two live copies of one signer at the same state. The original prevotes `V` in a round; the copy asks for a Nil prevote in that round | Both released, both signatures valid, every request answered ok by all four witnesses: a prevote changes no witness field, so the second request was a replay (unit probe; four real witness daemons) | Change 24: the request, the witness's watermark and the signed receipt carry a digest of the exact vote (or height advance). An equal sequence number with another digest is refused. The copy is refused in all 60 attempts; a copy that asks for the very same vote is given that vote |
| A validator stopped while a request is unbacked and two witnesses hold it | Quarantined at restart for good. On real processes: two of six validators killed during a witness outage both ended with exit code 3, and with one Byzantine validator per axis the height could not commit | Change 25: the request is written to the signer's database, with everything needed to finish it, in the transaction that records its intent and before any witness is asked. A restarted signer checks it against its signed slots and repeats it unchanged before anything else. Both validators resume and the height commits |
| The same with one witness holding the request, and another witness down | The restart dropped the request; the validator's next, different, request was refused by that witness from then on, so three answering witnesses were not enough: no vote in 60 attempts | Change 25: the start-up check counts a witness as holding the signer's state if it holds the recorded state or the journalled request, and the repeat is a replay to the witness that has it. Signed on the first attempt |
| One witness takes a second or more over every request | Every request waited for all four: 1,504 ms a request on a real validator process with one witness sending a byte a second (4 requests completed in 8 s) | Change 26: a request returns when three receipts for it are in; a witness still busy with an earlier exchange is skipped. 22 ms a request in the same run when the change was made (15 completed in 8 s); 19 ms on the final code (16 completed) |
| A validator restarts while two witnesses hold its state, one is an operation behind and one is down (found in review of changes 24 to 26: a matrix of 826 stops with real SIGKILL) | Nothing was decided and the validator waited for the fourth witness. Already so at `b30f8f2`; change 26 made it common, because a request no longer waits for the fourth witness, so a validator stopped right after recording leaves that witness behind. 20 of the 826 stops ended this way with three witnesses up | Change 27: the signer's last recorded operation is sent again to a witness that answered with an older state, and that witness takes it. The operation was backed before it was recorded; a witness stores it only if it is ahead of what the witness holds. It is never sent to a witness that holds nothing for the key. That left 3 of the 826 waiting: a witness that held nothing for the key and another down. Change 28 closes those (next row) |
| The same with the witness that is behind holding nothing for the key, because it lost its database or never received a request for it (left open by change 27; found waiting in 3 of the 826 stops, and found by an exhaustive check to end in a final quarantine when a lost database meets a witness that never received a request) | The validator waited until the witness that was down answered, or was quarantined for good with all four answering | Change 28: an empty witness is sent the operation too, when two witnesses hold the state on their own. Checked over every history of three operations and every single fault: an up-to-date signer always starts, a stale one never does. The crash matrix, with the carve-out for this case removed, fails on `69b81ea` and passes on the final code |
| All eight validators stop at the moment a height commits; two had journalled their height advance (found in the same review) | The two resumed the advance and moved on, but the commit certificate had been in the memory of the stopped process and they never sent it; the other six stayed at the old height (3 of 3 runs) | Repair of change 25: a resumed advance puts its certificate back among those the node re-sends. All eight reach the target height |

Why change 27 gives nothing to a signer whose own database is behind: a state that three witnesses backed leaves at most one witness older than itself, so sending an older operation again can bring up one witness, and one, with or without a witness that agrees with everything, is not three (unit check with a stale copy, with and without such a witness). That holds for witnesses that keep what they stored. A witness that lost its database holds nothing, would take anything, and cannot say that nothing newer was backed; so the replay is never sent to a witness that holds nothing for the key, and such a witness is not counted. As first committed (`afa77be`) the replay went to every witness, and the liveness review showed a stale copy starting and signing once three witnesses had lost their databases, which the code at `b30f8f2` refused. A second form (`b619ca4`) still wrote to such a witness when the signer's own history was one operation long; the contract review of that commit showed a copy at its first operation starting with two emptied witnesses and the one honest witness that had stayed behind. The exception is gone. With the rule as it stands, emptied witnesses give a stale copy nothing, however many they are and however often it tries (unit checks, for a copy two operations old and for one at its first operation).

A randomized search written for the review (`probes/fence-limits/fence_search.py`: up to three signer copies, stops and restarts, late and lost deliveries, optionally a witness that backs everything) found the prevote conflict on `b30f8f2` in 6 of 300 schedules and nothing in 5,300 schedules on the final code. A search that finds nothing is not a proof.

A correction to an earlier summary. The third adversarial review of section 5.3 ran about 26,500 random schedules on commit `bfb28c2` (signer copies, restarts, lost replies, a witness that lies). `.claude/state.json` and the pull-request text summarized that as "no safety break". Those runs did see two live copies at the same state release different prevotes (in 131 of 3,000 runs with copies, 172 of 3,000 with a lying witness, and 421 of 2,500 and 249 of 1,500 runs with mirrored signers, by the review's saved outputs): the limit then recorded, the first row of the table above. They found no other conflict, they were on `bfb28c2`, and they were not repeated on later commits; the search in this repository is a new one.

Why one faulty witness is not enough to break the first row: a request is backed by three of four witnesses, any two such sets share two witnesses, and at least one of those two is honest and holds one digest for that sequence number. A unit check plays a witness that signs a receipt for whatever it is asked; one of two different votes is released and the other never. This is an argument and a test with four witnesses in one process, not a proof, and on the loopback testnet the four witnesses are not independent parties.

What is signed after a restart is what was journalled: the bytes to sign are in the journal row, the row's digest must be the digest of those bytes, its sequence number the next one, its slot not signed yet, and the certificate behind a lock or a height advance is verified again; a row that fails any of these quarantines the signer (unit checks change one field at a time). No signature exists, in memory or on disk, before the witnesses have backed the request: the signature is made in the step that records it, and that step also deletes the journal row.

Still open, each shown by a unit check, a review experiment or by reading: with one witness down for good every request needs the other three, so a slow one among them again costs each request what it takes, and a reply slower than the 1.5 s deadline costs a repeat (review experiment on real processes: median 901 ms a request with replies after 0.3 to 1.2 s; with replies after 0.3 to 3 s, 14 of 28 requests needed a repeat and the longest took 10.5 s; no wedge); witnesses put back to an older state they once held (a restored backup, not an empty database) look like witnesses that are behind, so two of those and one that agrees with everything bring a signer whose database is behind to three (a unit check records it; before change 27 that took three witnesses at exactly its state); under two faults, a liar and a lost database together, with the honest witness that stayed at a stale copy's state, let the copy start (change 28 gives this up; two liars already did at `b30f8f2`, and the same four answers are what an up-to-date signer sees with one liar and one witness that never received a request, so no rule over them separates the two); two live copies that ask for different votes at the same moment can split the witnesses two and two, after which neither is ever backed and that validator signs nothing more until one copy is removed (safe; an operator's error); a copy at the same state as the original that advances the height first carries on and the original is shut out; witness and signer databases written before change 24 are refused or quarantined, with no migration; the 1.5 s deadline bounds socket I/O with numeric addresses, not name resolution, thread scheduling or the time to verify a receipt; the process lock does not cover a forked child, which inherits it; a journal row is checked against the signed slots, its digest and its certificates, but a proposal or unlock proof stored with a journalled prevote is not verified again at restart (it was verified before the row was written); and the start-up replay of change 27 writes to witnesses before continuity is shown, on the argument above, which is tested and not model-checked.

How these four changes were reviewed, because it bears on how far to trust them. A first round, on changes 24 to 26, was cut off by a usage limit before any reviewer reported; the safety and crash-recovery reviewers had written the randomized search, the crash matrix and the whole-cluster stop by then, and reading their output afterwards gave change 27 and the repair. A second round on the committed code ran a contract review and reviews of the written claims and of liveness. It found that the check for distinct witness keys compared their hexadecimal text and not the keys (one key in upper and lower case passed), that five of the checks on a journal row could be deleted without any unit check failing, that the node repair had no check in CI, that a thread which could not be started left its witness marked busy for good, that change 27 as first committed let a stale copy of the signer start once three witnesses had lost their databases and made a restart wait 1.5 s longer for a witness that never answers, and stale wording in three documents; each is fixed, all but the wording with a check that fails without the fix. A third round, the contract review of the commit with those fixes (`b619ca4`), found that the crash matrix's driver did not pass a new argument on, so the matrix could not run on that commit, and found the first-operation exception described above; both are fixed, and seventeen one-line mutants of the journal, replay and client rules are each caught by a unit check. The liveness review tried, on real processes and on the code as first committed, without finding a wedge: one slow witness across 20 height advances and 14 restarts, one witness down for good with another slow, 2,000 requests with a witness that never answers (no growth in threads or descriptors), and 200 restarts each right after a backed operation with a rotating witness down (all 200 came up at the first try, 119 of them through the replay of change 27); a witness request on four healthy witnesses took 21.9 ms at the median against 25.6 ms on `b30f8f2`.

Runs on the final code, changes 9 to 28 (2026-11-25): `test_p5_liveness.py` 142 checks pass (among them the exhaustive start-up check of change 28), and `test_p0_f1_f2_controls.py` 14 of 14 on 4 CPUs and on 2. `test_p5_hidden_lock.py`, fifteen scenarios: 3 of 3 runs on 4 CPUs and 3 of 3 pinned to 2 CPUs, none repeated. The three lock scenarios committed in round 1 in 9 of 9 on 2 CPUs, and on 4 CPUs in round 1 in 9 of 9. The seven message scenarios committed in round 1 in 21 of 21 on 2 CPUs and in round 1 in 21 of 21 on 4 CPUs. The witness outage committed in round 1 in 3 of 3 on 2 CPUs, and in round 1 in 2 of 3 and round 2 in 1 on 4 CPUs; in all six outage runs every validator that was refused got its pending request backed on a repeat (the scenario asserts it). With two witnesses down at start-up all six validators waited in all six runs and then committed, in round 1 in 3 of 3 on 2 CPUs and in round 1 in 3 of 3 on 4 CPUs. With two validators killed during the outage and started again, both resumed their journalled request in all six runs and the height committed, in round 1 in 2 of 3 and round 2 in 1 on 2 CPUs and in round 1 in 3 of 3 on 4 CPUs. Campaigns C1 to C4: 2 of 2 runs on 4 CPUs and 2 of 2 on 2 CPUs. The crash matrix (826 stops with real SIGKILL against the real witness daemons, one run on 4 CPUs, no case exempted) ended with no anomaly. The stop of all eight validators at commit ended with all eight at the target height in 3 of 3 runs on 4 CPUs and in 1 of 1 pinned to 2. The randomized search found no violation in 5,300 schedules. Those are local runs on the code as committed, counted by script from the logs. Earlier batches saw commits as late as round 4 when an honest-led round ran out of time. The first CI run of changes 11 to 15 (a 2-CPU hosted runner) committed all three lock scenarios in round 2 and one message scenario in round 4; the checks then bounded the commit round, and that bound was replaced by a direct check that a certificate was relayed.

## 6. Caps on attempts in the weave

### 6.1 A cap each validator applies on its own count is unsafe. **Model-checked**

`WovenP2_LocalCap.tla` extends the canonical spec with "a validator that has itself left K rounds without deciding records the withdrawal on its own".

| Config | Validators | Rule | Result |
|--------|-----------|------|--------|
| `localcap_1x1_K1.cfg` | 1 Warp + 1 Weft, none faulty | cap of 1 | `Inv_Agreement` violated, 8-state trace. |
| `localcap_1x1_K5.cfg` | same | cap of 5 | `Inv_Agreement` violated, 12-state trace. |
| `localcap_1x1_K1_guard.cfg` | same | cap of 1, only if not locked | Safe. Complete: 169,177 distinct states, depth 19. |
| `localcap_4x1_K1_guard.cfg` | 4 Warp + 1 Weft, none faulty | cap of 1, only if not locked | `Inv_Agreement` violated, 12-state trace. |

The shortest trace has `K + 6` steps: four votes, one decision by the validator that saw both precommits, `K` timeouts at the other, one local withdrawal. No validator is faulty; one message is late. Refusing the local withdrawal to a locked validator is enough with two validators and not with five.

### 6.2 A cap whose outcome is decided. **Measured (model)**

Model (`rule_of_five_model.py` part B): 4 x 4, one silent validator per axis, each validator's context check accepts a genuine question with probability `qv`, an attempt on a decidable question fails for network reasons with probability `beta`.

```
P(question can reach 3 + 3)              g = qv^6                      (0.7351 at qv = 0.95)
P(decidable question withdrawn at cap K) = beta^K                      (counting honest-led attempts)
P(question was decidable | K failures)   = g beta^K / (g beta^K + 1 - g)
failures for confidence c                K >= ln[(g/(1-g)) (c/(1-c))] / ln(1/beta)
```

| beta | Wasted attempts per 1000 at cap 5 | Decidable questions withdrawn per 1000 | P(decidable given withdrawn) | Failures for 95% / 99% |
|-----:|-----:|-----:|-----:|:----:|
| 0.1 | 1,406 | 0.01 | 0.0000 | 2 / 3 |
| 0.3 | 1,639 | 1.79 | 0.0067 | 4 / 5 |
| 0.5 | 2,037 | 22.97 | 0.0798 | 6 / 9 |

With no cap (a 50-attempt expiry) the wasted attempts are about 13,300 to 14,000 per 1000.

Refuted, three readings of that table:

- "Withdrawn questions were bad." Every question in the model is genuine. 26.49% cannot reach a quorum while two validators are silent. 89.5% of those are blocked only by the outage and pass when the validators return; the rest (2.78% of all questions) fail with all eight live (`review_numbers.py`).
- "Five failures make it 99% sure the question is the problem." That uses the pessimistic share above. With qv = 0.99 and no silent validator, 67% (beta 0.3) to 96% (beta 0.5) of questions withdrawn after five failures were decidable.
- "beta^5". Validators see rounds, not honest-led attempts. Five consecutive rounds hold 3, 4 or 5 honest proposers, so the rate is `beta^3` in the worst alignment.

### 6.3 What happens to a withdrawn question. **Measured (model)**

`unasking_rules_model.py` part 1: one question per height with a backlog, outages (one silent validator per axis) 10% of the time with mean length 100 base timeouts, qv = 0.95, beta = 0.1, twelve seeds.

| Policy for a question that keeps failing | Committed per 1000 time units | Avoidable losses per 1000 questions |
|------------------------------------------|-----:|-----:|
| No cap (50-round expiry) | 27 | 0.00 |
| Withdrawn for good after 5 rounds | 632 | 4.61 |
| Withdrawn, asked again at once | 242 | 1.20 |
| Withdrawn, asked again on any change | 261 | 0.00 |
| Withdrawn, asked again when a validator that was missing is back | 614 | 0.04 |

"Avoidable" means the question would pass with all eight validators live.

Assumptions that decide this ranking (from review):

- A validator's "no" is a fixed property of the question. If it is a passing state, asking again at once is best and the last policy is no better than withdrawing for good.
- Validators can tell who was missing. They see only signatures; a faulty validator that poses as missing pushes the last policy down to the level of "on any change" (261 against 614 per 1000, 57% less throughput).
- One question per height. That is the test fixture, not the protocol. If a proposer may pick another question the cap matters much less: review reported no cap rising from 27 to 354 per 1000 and the cap's advantage falling from 23 times to about 2. That variant is not among the scripts here, so 354 and "about 2" are not reproduced.
- A failed round is charged two step timeouts. Section 4 shows the cost is between one and two.

### 6.4 The harness's own cap. **Measured (trace)**

The finish gate stops after 3 failed attempts or as soon as the same failure repeats. In the local trace file on 2026-11-23 it had run 51 times: 38 in real sessions and 13 hand-run hook tests. 50 passed at the first check, one hand-run test was blocked once, and no run reached a second attempt. A cap of 5 instead of 3 would have changed none of them.

That is thin evidence, and the first version overstated it ("a 95% upper bound of 5.7%" treated the 51 rows as independent trials). 37 of the 38 real runs come from one session, and 22 of the 38 were cached passes in which no check ran. Of the 16 real runs that executed a check, none reached the cap, which bounds the rate only below 17% at 95%. The trace file is local and not in the repo, so these counts are a snapshot.

## 7. Mu: three rules for unasking, and what they do

Unasking acts on the question: it is withdrawn because it could not be judged as posed. Unanswering would act on an answer already given, which others may have relied on.

1. **Without prejudice.** A withdrawn question does not count against whoever asked it.
2. **Ask again only when something has changed**, and never re-roll evidence that was already available.
3. **Agreed, with proof.** A withdrawal is decided like any answer, needs proof that the rounds failed, and only the question or its withdrawal may be voted on.

### 7.1 A gate with a third outcome. **Proved**

Attestations `i` have weights `w_i >= 0` summing to 1 and a threshold `theta`. Each is a yes or a no, not a score: positive (set `P`), negative (`N`) or missing (`M`).

```
accept  iff  w(P) >= theta
reject  iff  w(P) + w(M) < theta          (it could not pass however the gaps were filled)
mu      otherwise
```

- (a) Withholding never helps. Moving an attestation from `P` or `N` to `M` cannot raise `w(P)`, so it never turns a reject or a mu into an accept.
- (b) A gap never causes a reject by itself. Replacing a positive attestation by a missing one leaves `w(P) + w(M)` unchanged.
- (c) A verdict is final. After accept, filling gaps can only raise `w(P)`. After reject, filling gaps can only lower `w(P) + w(M)` or leave it. So the verdict equals the one complete information would give.

### 7.2 The five-attestation gate. **Measured (model)**, exact

Weights geo 0.20, bio 0.25, inv 0.25, env 0.20, mesh 0.10; threshold 0.7; genuine attestations positive with 0.95, forged with 0.30; an attestation missing with 0.20 per ask.

Which sets of positives pass: all five, any four, and exactly two of the ten triples ({geo, bio, inv} and {bio, inv, env}, which weigh exactly 0.70). It is not a 4-of-5 rule on paper, but the two triples pass only on the knife edge: any score below 1.0 removes them.

| How a missing attestation is treated | Genuine accepted | Genuine refused | Mu | Forged accepted | Forged accepted when the forger hides failures |
|---|---:|---:|---:|---:|---:|
| Counted as "no" | 0.7045 | 0.2955 | 0 | 0.0294 | 0.0572 |
| Dropped and the rest rescaled | 0.9402 | 0.0598 | 0 | 0.0683 | 0.8319 |
| Third outcome | 0.7045 | 0.0119 | 0.2836 | 0.0294 | 0.0572 |

Rescaling accepts an item whose only attestation is a positive mesh reading. With hiding it is exactly "best single score at least theta": `1 - 0.7^5 = 0.8319`.

Rule 2 at the gate. On mu, only the missing attestations are asked for again.

| Re-asks | Honest: accepted / refused / still mu | Forger hiding failures, results fixed | Forger, each re-ask a fresh draw |
|--:|:--|--:|--:|
| 0 | 0.7045 / 0.0119 / 0.283604 | 0.0572 | 0.0572 |
| 1 | 0.9471 / 0.0169 / 0.036010 | 0.0572 | 0.2639 |
| 3 | 0.9806 / 0.0182 / 0.001133 | 0.0572 | 0.7043 |
| 5 | 0.9817 / 0.0183 / 0.000045 | 0.0572 | 0.9104 |

`0.0572 = 1431/25000 = P(w(P) >= 0.7)` at rate 0.30. With fresh draws each attestation ends positive with `1 - 0.7^(k+1)`.

From review: the gate cannot enforce "never re-roll" alone. Each result has to be signed by the sensor and tied to the question. If 10% of re-asks are fresh draws, forged acceptance at five re-asks is 0.13 (each attestation ends positive with 0.399; `review_numbers.py`).

### 7.3 Rule 1 and an asker's breaker. **Measured (model)**, exact

A breaker that trips after 3 anomalies trips after `3/p` submissions on average, `p` being the chance of an anomaly.

| Gate | Mu counts as an anomaly | Mu does not count (rule 1) |
|------|---:|---:|
| Missing counted as "no" | 10.2 | n/a |
| Third outcome, no re-ask | 10.2 | 251.5 |
| Third outcome, up to 5 re-asks | 163.5 | 163.9 |
| Third outcome, mesh sensor dead for good | 30.1 | 214.0 |

Rule 1 has a price. A forger that hides its failures is never refused, only left at mu, and each try is accepted with 0.0572, so `P(at least one forgery accepted in n tries) = 1 - (1 - 0.0572)^n`: 0.1621 with three strikes where mu counts, 0.2553 with one shared budget of five, 0.3381 if mu has its own cap of five beside the three strikes (the forger's best reply uses both: seven tries), 0.9475 after 50 tries with no cap.

From review: with re-asks in place rule 1 buys an honest asker almost nothing (163.5 against 163.9). It matters where a gap is permanent, and there the first intervention comes after 56.7 submissions on average (the first of five mus or three refusals; `review_numbers.py`) instead of 30.1, not after 214.

### 7.4 Rule 3 and abuse of withdrawal. **Measured (model)**, exact

One Byzantine validator per axis, all 128 placements and starting slots, a question every honest validator accepts, honest rounds failing with probability `beta`. `P` is the chance that this good question is withdrawn, whoever caused it; the last row of the table is the same chance with no Byzantine validator.

```
no proof, pair's own round as fallible as any:   P = (1 - beta) * sum_r beta^r * (2/8) = 1/4
cap of K rounds, no proof (plant a lock):        P = 1/4 + (3/4) beta^K
K = 5 certified failed rounds:                   P = (8 beta^5 + 80 beta^4 + 40 beta^3)/128,   worst alignment beta^3
K = 7 certified failed rounds:                   worst alignment beta^5
```

| Rule for withdrawing | beta = 0 | 0.1 | 0.3 | 0.5 |
|---|---:|---:|---:|---:|
| No proof | 25% | 25% | 25% | 25% |
| Cap of 5 rounds, no proof | 25% | 25.0008% | 25.18% | 27.34% |
| 5 certified failed rounds, average | 0 | 0.0376% | 1.37% | 8.01% |
| 5 certified failed rounds, worst alignment | 0 | 0.1% | 2.7% | 12.5% |
| 7 certified failed rounds, worst alignment | 0 | 0.001% | 0.243% | 3.125% |
| 5 certified failed rounds, no Byzantine validator (`beta^5`) | 0 | 0.001% | 0.243% | 3.125% |

At beta = 0.5 the pair adds 4.9 points of the 8.01% average. Seven rounds in the worst alignment cost what five cost with no adversary.

Refuted, rule 3 as first written (certificates of 3 + 3 Nil precommits, ordinary lock rules for the withdrawal):

- When the honest validators are split on a genuine question, the pair need only abstain: honest Nil precommits certify the failed rounds and the question is withdrawn. At qv = 0.95, 26.49% of questions fail if the pair abstains (5.85% at 0.99); for 25.05% the pair's votes are what decides, and the other 1.44% fail whatever the pair does.
- One faulty validator can plant a lock on the genuine question itself. Then neither the question nor its withdrawal reaches 3 + 3 and the lock round cannot be certified, so the height stalls again.

Section 8 is the repair and its limits.

## 8. Withdrawal as a decided value. **Model-checked**

`formal/formal_p2_corrected/WovenP2_Unask.tla` extends the canonical spec.

- Values are the question and Mu. Votes for the question follow the canonical rules.
- A round is certified failed by Nil precommits: on Warp or on Weft (`CERT_MODE = "either"`), on Warp and on Weft (`"both"`), or not at all (`"none"`, a negative control).
- An honest validator may prevote Mu in round `r >= MU_MIN_ROUND` only if every round below `r` is certified failed. This overrides its lock.
- It precommits Mu on a prevote quorum for Mu under the same certificates. Mu is then decided by a product quorum like any value.
- Adversary: the whole Byzantine ballot exists from the first state and every Byzantine validator counts as a Nil precommitter. Honest guards read those sets positively, so a pass covers every weaker adversary.

**Lemma 8.1 (one axis can certify a failure). Proved.** If axis `A` has at most `f_A` Byzantine validators and `Q_A` validators of `A` signed Nil precommits in round `r`, no value has a precommit product quorum in `r`. Proof: at least `Q_A - f_A` of the Nil signers are honest and signed nothing else in `r`, so at most `n_A - (Q_A - f_A) = 2 f_A` validators of `A` precommitted a value, and `2 f_A < Q_A` because `Q_A = n_A - f_A >= 2 f_A + 1`. A decision needs `Q_A` on `A`.

**Lemma 8.2 (both axes). Proved.** If Nil quorums exist on both axes and at least one axis is within its bound, Lemma 8.1 applies to that axis.

**Why the override is safe under those certificates. Derived**, and model-checked below. Suppose the question is decided in round `r`. Mu can only be prevoted in a round `R > r` if round `r` is certified failed, which the lemma excludes; in round `r` itself two prevote quorums for different values would need an honest double vote (Lemma 5.1). Suppose instead Mu is decided in round `R`. Then a quorum of validators is locked on Mu from `R`, and the question can only be voted for later with a prevote quorum for it from a round at or after `R`, as for any locked value.

Certificates for every earlier round are needed, not only from the voter's own lock round: a validator that locked again later would otherwise skip the round in which the question was decided. **Model-checked:** `WovenP2_UnaskWeak.tla` replaces the rule by that weaker one, and TLC finds Agreement violated with two validators, neither faulty, in four rounds (table below). Three rounds, or two rounds at 4 Warp + 1 Weft, cannot tell the two rules apart.

TLC 1.7.4. Unless a row says otherwise: two rounds (`Rounds = {0, 1}`), `MU_MIN_ROUND = 1`, honest validators symmetric per axis. Run with `formal/tlc/run_core.sh <module> <config>`; the module is `WovenP2_Unask.tla` except for the `unaskweak_` configs (`WovenP2_UnaskWeak.tla`) and the `unaskprobe_` configs (`WovenP2_UnaskProbes.tla`).

| Config | Validators, Byzantine | Certificate | Result |
|--------|----------------------|-------------|--------|
| `unask_4x1_either.cfg` | 4 Warp + 1 Weft, {w4}: both axes within bound | either axis | Safe. Complete: 850,094 distinct states, depth 25. |
| `unask_4x1_either_mu0.cfg` | same | either axis, `MU_MIN_ROUND = 0` | Safe. Complete: 2,566,184 distinct states, depth 25. |
| `unask_4x1_both.cfg` | same | both axes | Safe. Complete: 570,582 distinct states, depth 25. |
| `unask_4x1_both_nosym.cfg` | same | both axes, no symmetry reduction | Safe. Complete: 3,192,900 distinct states, depth 25. |
| `unask_4x1_none.cfg` | same | none | Violated: `Inv_QuorumBarrier` (part of `UnaskSafety`), 13-state trace. |
| `unask_4x1_none_agreement.cfg` | same | none | `Inv_Agreement` violated, 18-state trace: w1 decides the question, w2 decides Mu. |
| `unask_4x1_r2_either.cfg` | 4 Warp + 1 Weft, {w3, w4}: Warp over its bound, Weft within | either axis | Violated: `Inv_QuorumBarrier`, 11-state trace. |
| `unask_4x1_r2_either_agreement.cfg` | same | either axis | `Inv_Agreement` violated, 15-state trace. |
| `unask_4x1_r2_both.cfg` | same | both axes | Safe. Complete: 68,289 distinct states, depth 19. |
| `unask_4x1_3byz_r3_both.cfg` | 4 Warp + 1 Weft, {w2, w3, w4}: Warp far over its bound; three rounds | both axes, `MU_MIN_ROUND = 0` | Safe. Complete: 379,519 distinct states, depth 19. |
| `unask_1x1_r3_either.cfg` | 1 Warp + 1 Weft, none faulty; three rounds | either axis | Safe. Complete: 95,061 distinct states, depth 19. |
| `unask_1x1_r4_either.cfg` | 1 Warp + 1 Weft, none faulty; four rounds | either axis | Safe. Complete: 3,946,152 distinct states, depth 25. |
| `unask_4x4_either.cfg` | 4 Warp + 4 Weft, {w4, e4}: both axes within bound | either axis | No violation in 20 min; **not complete**: 10,540,223 distinct states, depth 17, 4.8 million still queued. |
| `unask_4x4_both.cfg` | same | both axes | No violation in 10 min; **not complete**: 3,548,128 distinct states, depth 17 (an earlier 15-minute run reached 5,352,827). |
| `unask_4x4_none_agreement.cfg` | same | none | `Inv_Agreement` violated, 23-state trace: w1 decides the question, w2 decides Mu. Found with the search constraint `NoHonestNil`. |
| `unask_4x4_r2_either_agreement.cfg` | 4 Warp + 4 Weft, {w3, w4, e4}: Warp over its bound, Weft within | either axis | `Inv_Agreement` violated, 20-state trace. Found with the search constraint `NoHonestNilPrevote`. |
| `unask_4x4_r2_both.cfg` | same | both axes | No violation in 10 min; **not complete**: 4,828,689 distinct states, depth 19. |
| `unaskweak_1x1_r4_either.cfg` | 1 Warp + 1 Weft, none faulty; four rounds; **weak rule** | either axis, from the voter's lock round on | `Inv_Agreement` violated, 25-state trace (3,986,819 distinct states searched). |
| `unaskweak_1x1_r3_either.cfg` | 1 Warp + 1 Weft, none faulty; three rounds; weak rule | same | No violation. Complete: 95,421 distinct states, depth 19. Three rounds do not show the defect. |
| `unaskweak_4x1_either.cfg` | 4 Warp + 1 Weft, {w4}: both axes within bound; weak rule | same | No violation. Complete: 850,094 distinct states, depth 25, the same count as the full rule: two rounds cannot tell the rules apart. |
| `unaskprobe_4x1_either_release.cfg` | 4 Warp + 1 Weft, {w4}: both axes within bound; probe | either axis | `NoReleaseHonestCertEither` violated, 19-state trace: a lock from round 0 is released on a certificate of honest Nil precommits alone. |
| `unaskprobe_4x1_both_release.cfg` | same; probe | both axes | `NoReleaseHonestCertBoth` holds. Complete: 570,582 distinct states, depth 25: no release on honest Nil precommits alone. |
| `unaskprobe_4x1_both_release_any.cfg` | same; probe | both axes | `NoRelease` violated, 22-state trace: the release happens when the Byzantine validator completes the certificate. |
| `unaskprobe_1x4_muthenq.cfg` | 1 Warp + 4 Weft, {w1, e4}: Warp over its bound; three rounds; probe | both axes, `MU_MIN_ROUND = 0` | `NoMuThenQuestion` violated, 11-state trace: a validator that precommitted Mu prevotes the question in a later round. |

The counterexample with one axis over its bound: w1 and e1 prevote and precommit the question in round 0 and w2 precommits Nil. With the two Byzantine Warp validators the question has a precommit quorum (w1, w3, w4 | e1), and round 0 also counts as failed on Warp (w2, w3, w4). So w1 and e1, both locked on the question, may prevote Mu in round 1, and one validator decides the question while another decides Mu.

What this settles:

| Certificate | Safe when | Can it release a planted lock? |
|-------------|-----------|-------------------------------|
| Nil quorum on either axis | Both axes are within their bounds. Not in Regime 2, where the base protocol is still safe. | Yes, with honest Nil precommits alone: in the stall of section 5 the three honest Warp validators precommit Nil in every round. **Model-checked** as a reachable behaviour (`unaskprobe_4x1_either_release.cfg`). |
| Nil quorum on both axes | At least one axis is within its bound, like the base protocol. | Not with honest Nil precommits alone: on the holder's axis all `n - f` honest validators would have to precommit Nil, and the holder precommitted the value. **Model-checked**: unreachable (`unaskprobe_4x1_both_release.cfg`, complete). The faulty validator on that axis can complete the certificate if it chooses (`unaskprobe_4x1_both_release_any.cfg`), so release is at the adversary's discretion. |
| None | Never. | n/a |

So the weave can unask a question safely, but the single-axis proof that makes unasking useful against a planted lock gives up the protocol's tolerance of one over-bound axis. Which to prefer is a design decision.

A precommitted withdrawal is not final until decided: a validator that precommitted Mu can prevote the question again in a later round through the ordinary proof rule (**Model-checked** as reachable in three rounds, `unaskprobe_1x4_muthenq.cfg`). Agreement is not affected in any run.

Limits: two rounds at 4 Warp + 1 Weft and above, three and four rounds only at the sizes the table names; no crash and resume; safety only, no liveness; `MU_MIN_ROUND` 0 and 1 (larger values only remove behaviours); none of the three full-size safe runs is complete.

Review of this model. A second reviewer attacked the module with variant runs (relaxed precommit shapes, mirrored axes, no symmetry reduction, `MU_MIN_ROUND = 0`, three and four rounds at small sizes, extra invariants, the probes above) and was cut off by a usage limit before it reported. Its 57 TLC logs contradict nothing in this section. The runs worth keeping were turned into the `unask_1x1_`, `unask_4x1_3byz_`, `unask_4x1_either_mu0`, `unask_4x1_both_nosym`, `unaskweak_` and `unaskprobe_` configs and re-run for the table; the rest are not in the repository and are not claimed here.

## 9. Two findings about supplied material

These concern scripts and papers supplied to the project, which are not in the repository.

**A breaker that trips only by rounding error. Proved** (the bound). The supplied circuit breaker, as read, updates an exponentially weighted mean and variance with the new residual and then scores the same residual: with weight `alpha`, deviation `d` from the old mean and old variance `v`,

```
mean'      = mean + alpha d
variance'  = (1 - alpha)(v + alpha d^2)
z          = |r - mean'| / sqrt(variance') = (1 - alpha)|d| / sqrt((1 - alpha)(v + alpha d^2))
z^2        = (1 - alpha) d^2 / (v + alpha d^2)  <=  (1 - alpha)/alpha
```

With `alpha = 0.1` the bound is exactly 3.0, the trip threshold, so `z > 3.0` is unreachable except by floating-point rounding. Measured on a re-implementation of that update rule (`probes/rule-of-five/breaker_bound.py`): a 10-sigma spike after 200 ordinary samples gives z = 2.85, and a million-sigma spike gives 3.000000. In floating point the score does exceed 3.0, by at most 8.9e-16, in 4.5% of 20,000 extreme cases of one kind and 0.5% of two others. The supplied script is not in the repository, so only the algebra and the re-implementation can be checked here.

**A gate that rescales over missing attestations. Proved.** If the score is the weighted mean of the attestations present, a submitter that may withhold attestations is accepted whenever its best single score reaches the threshold: a weighted mean of a subset never exceeds its maximum, and the singleton attains it.

## 10. What is not established

- Liveness of the P5 testnet in general. The repo has no liveness model; claims 5.2 to 5.4 (in section 5.1) and the account of the witness fence in subsection 5.4 are arguments, and the tests cover the fifteen scenarios of section 5. A lock taken too late for the next proposer to learn of it is an open gap (end of section 5.1).
- Whatever else one validator with a pinned certificate can send. Section 5.2 covers the message shapes that were tried, not all of them; the witness protocol in particular was read for one defect, not audited.
- The P0 controls outside this repository. F1 (a witness refuses a conflicting request at an equal sequence number) and F2 (timeouts on the signer's own clock) are enforced and tested for rev 3 and P5, and a TLS 1.3 minimum for P5; rev 3 has no TLS transport (`verification/test_p0_f1_f2_controls.py`; changes 17 to 20 and 24 of the testnet). The SIGKILL/mTLS and multi-height/HSM suites, the TLAPS proof stack and the P6 manifest tooling are not in this repository, and nothing is claimed for them.
- Exact timeout costs. Section 4 gives a range, and the queue model of section 6.3 charges the upper end.
- How often the finish gate's cap matters. The sample of section 6.4 is one session, mostly cached passes.
- Section 9 beyond its algebra: the supplied material is not in the repository.
- The ROF-5 / MU-5 package and proposals supplied on 2026-11-24. They are assessed separately in `docs/research/rof5-mu5-assessment.md` (two pasted TLA+ sketches checked and corrected in `formal/research_rof5_mu5/`); nothing in this document rests on them.
- A flake-free testnet start-up. One cause was found and fixed on 2026-11-24 (change 15: harness ports were taken from the kernel's ephemeral range, and a validator could find its port in use). Whether it was the only cause of the earlier start-up failures (one of nine campaign runs before change 11) is not known.
- The withdrawal rule beyond two rounds, with crash and resume, or implemented in the testnet.
- Any of the model parameters (qv, beta, outage shares, attestation rates) for a real deployment.
- Everything in sections 6.2, 6.3 and 7 is a model. The assumptions listed there decide the rankings.

## 11. Reproducing

```sh
# sections 2, 4, 6.2, 7.2: exact tables (a few seconds); with the trace file also section 6.4
python3 -I docs/research/probes/rule-of-five/rule_of_five_model.py
python3 -I docs/research/probes/rule-of-five/rule_of_five_model.py .claude/traces.jsonl
# sections 2 and 3: 41 exact checks written independently in review (about 40 s)
python3 -I docs/research/probes/rule-of-five/exact_checks.py
# sections 6.3, 7: queue simulation and exact gate tables (about 90 s)
python3 -I docs/research/probes/rule-of-five/unasking_rules_model.py
python3 -I docs/research/probes/rule-of-five/breaker_bound.py
# figures that came out of review (sections 2.5, 2.9, 3, 4, 6.2, 7.2, 7.3, 7.4): 31 exact checks (1 s)
python3 -I docs/research/probes/rule-of-five/review_numbers.py
# section 5: real processes, fifteen scenarios (1 to 2 minutes; needs openssl)
python3 -I verification/test_p5_hidden_lock.py
# section 5.4: the three witness-fence limits, on the current code (exit 0) and on b30f8f2 (exit 1)
python3 -I docs/research/probes/fence-limits/limits_probe.py verification
# sections 6.1 and 8: TLC
formal/tlc/run_core.sh WovenP2_Unask.tla unask_4x1_either.cfg
formal/tlc/run_core.sh WovenP2_UnaskProbes.tla unaskprobe_4x1_both_release.cfg
formal/tlc/run_core.sh WovenP2_UnaskWeak.tla unaskweak_1x1_r4_either.cfg      # about 5 minutes
formal/tlc/run_core.sh WovenP2_LocalCap.tla localcap_1x1_K5.cfg
```

Each script's saved output is next to it in `probes/rule-of-five/` (see the README there). TLC results with their configs are also listed in `formal/tlc/README.md`.
