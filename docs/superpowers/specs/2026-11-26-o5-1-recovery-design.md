# O5.1: anchored (2,1) pending-operation recovery (design, 2026-11-26)

Owner's choice: option 1, in full, as **research only**: this design and a TLA+ model. No signer,
witness or test code changes until the owner promotes the rule.

## Why

Change 35 makes an honest signer wait in one common case. It recorded `R`, journalled its next
request `J`, and crashed after `J` reached one witness; at the restart one witness is down. The
answers are `R, R, J, silent`, and the signer waits for the fourth witness. In the crash matrix
with registration that is 42 of 826 stops (5.1 %). The availability target is to clear all 42.
`docs/research/probes/recovery-o5-1/wait_pattern_check.py` checks the committed logs: **all 42
waits, on change 35 and on change 36, have exactly this shape.**

The Revision 3 ruling held any recovery until O5. The rejected O1-32C failed because two
witnesses restored to a stale `R` looked like honest ones; with the anchor (change 36) a restored
or wiped witness answers its anchored newest state, so that counterexample needs an anchor that
rolls back. The ruling's other conditions stand: no timeout, no mixed count, no genesis-only rule,
and a separate authorised step before `J` is applied where it is missing.

## Goals, non-goals, anti-goals

- **Goal.** The honest signer in the `R, R, J, silent` case starts at `J` without waiting for the
  fourth witness, and no other signer copy can use the rule to sign a conflicting operation.
- **Non-goals.** The other change-35 wait (`R, J, older, silent`); any change to the start rule
  itself; code.
- **Anti-goals.** A start on anything but three exact receipts of one state; a rule that only
  works at genesis; a second record on witnesses (option 2); anything that times out into a start.

## Approaches (chosen: 1)

1. **Exact (2,1) recovery on anchored witness sets (chosen).** Described below.
2. **The same with a recovery-claim record on each witness first.** Rejected: a witness that stores
   `J` already is the claim, so the record adds no safety, and releasing a stalled claim needs a
   timeout, which the ruling forbids.
3. **Keep the wait.** Rejected as a close: it is the current code, and it leaves a known
   availability hole open after its precondition (O5) landed.

## The rule

**Step 0, preconditions.** The start-up check of change 35 neither starts nor repairs, and:
- every witness of the set is anchored (protocol 3, generation pinned);
- the answers are exactly `R` from two witnesses, `J` from one, and one witness silent; nothing
  else, so no answer is a different operation at `J`'s sequence number or anything newer;
- `J` is this signer's own journalled request, and its successor of `R` (validated before the
  check, as `_restore_pending` already does).

The pattern does not by itself mean that two honest witnesses hold `R`: one liar can supply the
second `R`. Safety does not rest on it (below); the pattern only decides whether `J` is sent.

**Step 1, authorisation.** An explicit step before either `R`-holder applies `J`.
- Each of the two `R`-holders gives the signer a fresh single-use challenge.
- The signer queries the three answering witnesses with a nonce derived from both challenges,
  the key, and the state digests of `R` and `J`. Their protocol-3 answers are signed, bound to that
  nonce, and name each witness's generation.
- The authorisation is those three answers: from three distinct witnesses of the set, at their
  pinned generations, stating exactly `R`, `R` and `J`. It is bound to the signer (sent over the
  key's pinned mTLS identity), the witness-set generation, exact `R` and `J`, and the recipients'
  challenges.
- It lives in the signer's memory. A crash drops it.

**Step 2, application.** The signer sends `RECOVER(R, J, authorisation)` to the two `R`-holders
only. A recipient:
- verifies the authorisation (its own challenge, used once; three distinct witnesses, pinned
  generations and keys; exactly `R`, `R`, `J`; `J` ahead of `R`);
- applies `J` through its anchor **only if it still holds exactly `R`**, and answers with a receipt;
- answers a replay receipt if it already holds exactly `J`;
- refuses anything else (another state, another generation, an unseeded key).

**Step 3, start.** The signer starts at `J` only on **three exact receipts for `J`**: the
`J`-holder's fresh signed answer and the two recipients' receipts. `J` is then recorded like any
backed request. Two receipts never start it.

**After a crash between the two applications** the answers are `R, J, J, silent` (or a variant,
if another witness is now the silent one). Change 35's own rule resumes the same `J`: two exact
holders, the `R`-holder behind it, repaired to `J`, three exact holders. If the first application
never landed, the answers are `R, R, J, silent` again and a fresh authorisation is made.

## Why it is safe (Argued; model-checked as below)

- **Backing.** With anchored witnesses (assumption A of maths 5.10) and at most one liar, two sets
  of three witnesses share two, at least one honest, and an honest witness holds one state per
  `(h, seq)` and never goes back. So no two operations at one sequence number can both have three
  receipts, whichever rule a signer follows. The recovery adds receipts only for `J`, only from
  witnesses that held exactly `R` or `J`.
- **A stale copy cannot form the pattern.** If an operation `N` beyond `R` was backed, at least two
  honest witnesses hold `N` or later. Two `R` answers then come from at most one honest witness and
  the liar, and the `J` answer from a third: one of the two honest `N`-holders, which holds `J` only
  if `J` is `N`. So a copy that forms the pattern is recovering the operation that was backed.
- **Two live copies.** Each copy's `J` needs three exact receipts at one sequence number; the
  intersection argument allows at most one. If their answers split, change 34 halts them.
- **Without the anchor** a restored witness can present a stale `R`. With two restored
  witnesses the model violates `NoConflict` in 16 states with the recovery on and with it off
  with the same 16-state trace, which does not use the recovery (change 35's own exact-restore
  residual). That shows change 35 needs the anchor there; a first violation found earlier cannot
  show whether the recovery adds any. With one restored witness, recovery on against off, both
  runs are time-limited with no violation: inconclusive (results in the model README).

## Model

`formal/witness_fence/WitnessRecovery.tla`: change 35 with the anchor, plus the rule as separate
steps (`StartCheck` authorises, `DeliverRec` applies under the recipient check, `RecDone` starts
on three receipts). Four witnesses, threshold 3; liars that give one answer per check (`R`
included); restorers, wipers, a replaced and re-seeded witness; witnesses that go down while
holding anything (a silent witness that is ahead included); clones and two live copies; crashes at
every step, the one between the two applications included; late and lost delivery.

Properties: `NoConflict`, `SignedBacked`, `NoConflictBacked`, `NeverForgets`; `StartOnThree` and
`RecoveredUnique` too, but they only restate the model's guards (`StartOnThree`) or follow from
`NoConflict` (`RecoveredUnique`), so they catch modelling mistakes, not design faults. Added after
the contract review, in `WitnessRecoveryChecks.tla` (which extends the model without changing it):
`ReceiptsAreReal` and `RecoveryStartsOnItsReceipts` (every receipt counted toward `J` is a real
acknowledgement of `J`; they nearly restate the model's bookkeeping, so they check it, not the
design; checked with no faults at one operation per copy). Reachability checks that must fail, to show the cases are in the model:
recovery completes; it resumes after a crash between the two applications; it authorises while
the witness that did not answer is down holding a newer state (the first version of this check,
`rcr_silent_ahead`, read the wrong witness; see the README). Controls that must fail: the anchor disabled (two restored
witnesses, and one); the recipient check removed; a start on two receipts. Results:
`formal/witness_fence/README.md`, "Recovery".

## Left for promotion (not built)

Witness operations `RECOVER_CHALLENGE` and `RECOVER`; the client path after a change-35 wait; a
`RECOVERY_RESUMED` diagnostic; an anchored crash matrix whose 42 waits become starts. The tests
came first (2026-11-27, below); the implementation waits for the promotion gate.

## The interface the regression tests fix (2026-11-27)

`verification/test_p5_recovery_o5_1.py` is written against this interface and fails on change 36,
which has none of it. Names are in `run_p5_multiheight_testnet.py`.

**Constants and pure functions.**
- `RECOVERY_RECEIPTS_NEEDED = 3`: exact receipts for `J` before a start.
- `RECOVERY_CHALLENGE_TTL_S`: how long a recipient's challenge stays good. It must be below
  `ANCHOR_REENROLL_QUIET_S` (5 s); the cross-generation argument below rests on it.
- `recovery_nonce(kid, challenges, sd_recorded, sd_journalled) -> str`: 64 hex digits. It binds the
  key, both recipients' challenges (`{witness_id: challenge}`) and the state digests of `R` and `J`.
- `recovery_successor_ok(recorded, journalled) -> bool`, on 6-tuples (height, seq, max round, lock
  round, lock value, digest). `J` must be storable and be `R`'s next state: `(h, seq + 1)` for a
  vote, or `(h + 1, seq)` for a height advance.
- `recovery_recipient_accepts(held_sd, recorded_sd, journalled_sd) -> "apply" | "replay" | "refuse"`.
  This is the recipient's only decision. `held_sd` is the state digest the recipient's anchor
  holds for the key, or None. The two-receipt mutation patches the constant; the recipient-check
  mutation patches this function.

**Witness operations.** Only an anchored witness has them; an unanchored one answers
`unknown_op`. Both are refused with `anchor_quiet` during a re-enrolled witness's quiet period, and
with `anchor_unseeded` for a key it has not seeded.
- `RECOVER_CHALLENGE {key_id}` returns `{ok, witness_id, challenge}`. The challenge lives only in
  memory, so a restart drops it. There is one per key: a new one replaces the last. Each is used
  once and expires after `RECOVERY_CHALLENGE_TTL_S`.
- `RECOVER {key_id, challenges, recorded, journalled, answers}`. `answers` are three protocol-3
  `QUERY` answers bound to `recovery_nonce(...)`. The recipient's checks run in this order:
  1. It takes its own challenge out of `challenges`; the challenge is used up by any attempt.
  2. It verifies the authorisation: exactly two challenges, its own among them; every witness of
     the set anchored in its peers file; a successor; three distinct witnesses, each at its pinned
     generation and key and bound to the nonce. The answers must be exactly `R` from the two
     challengers and `J` from a third witness.
  3. Under the database lock, `recovery_recipient_accepts` decides. "apply" writes `J` through the
     anchor (the store rule of change 36), "replay" answers for the `J` already held, and anything
     else is `recover_state_moved`.
  The reply is a protocol-3 receipt for `J` whose `nonce` is the recovery nonce.

  Refusal codes:

  | Code | Cause |
  |------|-------|
  | `recover_unknown_challenge` | the challenge was never issued, already used, replaced, expired, or from before a restart |
  | `recover_bad_request` | the request is malformed |
  | `recover_wrong_key` | the answers are about another key |
  | `recover_set_not_anchored` | not every witness of the set is anchored |
  | `recover_not_successor` | `J` is not `R`'s next state |
  | `recover_challenges` | the request does not carry exactly two challenges, with the recipient's among them |
  | `recover_nonce_mismatch` | an answer is not bound to the recovery nonce |
  | `recover_duplicate_witness` | two answers come from one witness |
  | `recover_stale_generation` | an answer names a generation other than the pinned one |
  | `recover_bad_signature` | an answer's signature does not verify |
  | `recover_pattern` | the answers are not exactly `R` from the challengers and `J` from a third witness |
  | `recover_state_moved` | the recipient holds neither exactly `R` nor exactly `J` |
  | `cross_validator_spoof_refused` | another key's mTLS identity sent the request (as for every operation) |

**Client.**
- `PinnedMTLSWitnessClient(..., recovery=False)`. With `recovery=True`, every endpoint anchored,
  and a change-35 wait of exactly `R, R, J, silent` (nothing else answered), `verify_continuity`
  recovers instead of raising `ExactTargetWait`. Each step goes through `rpc_one`:
  1. `RECOVER_CHALLENGE` to the two `R`-holders;
  2. one `_rpc_all` round of nonce-bound `QUERY` to the three answering witnesses, which must
     answer exactly `R`, `R`, `J`;
  3. one `_rpc_all` round of `RECOVER` to the two `R`-holders only.
  It starts iff `RECOVERY_RECEIPTS_NEEDED` distinct witnesses give a verified, exact answer or
  receipt for `J` bound to this attempt's nonce: the `J`-holder's answer and the receipts. If it
  does not start, the wait is raised as before.
- On a start through the recovery, `client.last_recovery` and the signer's
  `recovery_resumed_diagnostic` hold `{"event": "RECOVERY_RESUMED", "recorded": [...],
  "journalled": [...], "receipts": [witness ids]}`; otherwise they are None. The signer resumes
  `J` as its pending request (`resumed_request`), and `settle_pending` signs exactly the journalled
  bytes.

**The cross-generation invariant the tests attack (argued, not yet checked).** Promotion needs
this argued completely or checked in a targeted model run.
- **Setup.** A copy starts at `J` on receipts from `A` and `B` (applied at `t_A` and `t_B`) and
  `C`'s answer. Suppose `A` is re-enrolled at `t_e > t_A` and seeded at `t_s >= t_e + 5 s`.
- **Seeding.** Seeding needs every other witness on one exact state, so a seed that lets `A` back
  a conflicting `K` at `J`'s sequence number needs `B` at a state other than `J` at `t_s`. Then
  `t_s < t_B`, so `t_B - t_A > 5 s`.
- **The bound.** A recipient applies only within `RECOVERY_CHALLENGE_TTL_S` of issuing its
  challenge. Both challenges are issued before the authorisation, and so before `t_A`. Therefore
  `t_B - t_A <= TTL < 5 s`, which contradicts the seeding step.
- **Receipts.** A delayed receipt counts only in the attempt whose nonce it carries, and a copy
  pinned at the new generation never counts an old-generation receipt.
- **Limit.** The argument covers one re-enrolment during one attempt. The model run must cover
  the rest (two re-enrolments, a liar among `B`, `C` and `D`, and clock skew between witnesses).

**What the tests found about this invariant** (oracle, 2026-11-27):
- **Two checks overlap.** A delayed `RECOVER` reaching `B` after `A`'s re-enrolment is refused
  twice over. Its challenge has expired (it outlived the 5 s quiet period). And once the roster
  act has updated `B`'s peers file, `A`'s answer in the authorisation names a retired generation
  (`recover_stale_generation`).
- **When only the TTL holds.** It is the one barrier while a recipient's view lags the roster
  act. `test_liar_at_c_delayed_request_reaches_b_before_the_roster_act` puts `B`'s peers file
  back to generation 0 for that reason, and it is the test the TTL mutation targets.
- **Without the TTL in that case.** The copy **starts** on `{A-old, B, liar C}` while `K` is backed
  by `{A-new, liar C, D}`, so there is a conflicting quorum at the start. It still signs nothing:
  `settle_pending` sends `J` again, `A-new` and `D` refuse it as a conflict, and change 34 halts
  the copy. So the TTL protects the start, and the re-attestation at settle (with change 34)
  protects the signatures.
- **What the promotion gate must state.** The gate's argument must cover start-level conflicts
  (`NoConflictBacked`), not only conflicts between emitted signatures.

## Owner's decisions (2026-11-27, after the regression tests)

- **Status.** O5.1 stays on hold for runtime implementation. `oracle.patch` and `oracle.py`
  are kept as reproducibility fixtures: they make the 32 passing tests and the mutation failures
  reproducible.
- **Promotion gate: no conflicting starts.** Two copies of one signer must never *start* on
  different operations at the same sequence number. This holds even when settle would later stop
  one of them from signing.
- **What the model or proof must cover:**
  - a recipient whose generation list is stale;
  - delayed delivery;
  - re-enrolment;
  - the time between applying `J` and starting.

  If the challenge's expiry supplies the guarantee, the gate must show that an old authorisation
  becomes unusable before the new generation can contribute to a conflicting start, accounting
  for clock skew and work in flight.
- **Expiry only invalidates an authorisation.** It is never a reason to start or to repair.
- **Availability criterion (revised).**
  - **Live load runs:** reported as 41 resumes at the 42 baseline stops, with one stop in each run
    forming the excluded `R, J, older, silent` shape.
  - **Acceptance:** replay all 42 baseline stops with controlled receipt delivery
    (`crash_matrix.py --controlled --stops-from <baseline log>`). Every eligible case
    (`R, R, J, silent`) must resume the same `J` while the fourth witness stays down.
  - **Load matrix:** count the observed life-2 shapes (the `SHAPE` lines); the requirement there
    is zero new anomalies.

**The gate model** (2026-11-27; `formal/witness_fence/WitnessRecoveryTime.tla`, README section
"The promotion gate across a re-enrolment"). This is a targeted model with explicit time. It
reproduces the oracle's conflicting start when expiry is extended past the quiet period and the
recipient's view is stale. It finds that no conflicting starts holds only under two bounds:
1. the recipient's challenge expiry ends before the re-enrolled witness's quiet period, each read
   on its own clock with its clock error: `TTL + ε < QUIET − ε`;
2. every ordinary `ADVANCE` round counts only applies within a window shorter than the quiet
   period.

Without (2), a second route breaks the gate even with (1) respected. The other copy's ordinary
round for `K` spans the re-enrolment while this copy recovers `J` with the new generation. Change
36 did not enforce (2) (until change 37, below): a process pause inside `_rpc_all`'s spawn loop
spread a round.
The same gap lets change 36's ordinary path start two operations by itself.

The quiet period then read wall time, so it also needed a clock that does not step. With both bounds,
the model's runs at the bound are complete and safe, and an invariant argument extends the
result beyond the model's horizon. It covers one re-enrolment and one liar. The gate is
therefore met for the protocol only with (2) added, and that is a change to change 36: the
owner's decision.

**Change 37** (owner's decision of 2026-11-27, made separately with its own tests; O5.1 stays on
hold for runtime implementation). It adds (2): one absolute deadline per witness round, set
before the first exchange, with only replies read before it counted. The whole start-up check,
which counts answers from several rounds, gets one window of 4.0 s; an O5.1 recovery inside the
check (challenges, authorisation, RECOVER) would fall within it too. And it moves the quiet
period onto an elapsed-time clock that restarts in full at every witness process start. Maths
§5.10a has the details.

For O5.1 this fixes the clock assumptions. An implementation must keep its recovery challenge's
life within `check_timing_bounds(TTL, QUIET, CLOCK_RATE_ERROR)`, measured on the recipient's
elapsed-time clock; the regenerated oracle checks it at witness start-up. Expiry still only
invalidates an authorisation.

**Skew.** The model's completed runs are all without clock skew. Skew coverage rests on the
written containment argument (zero skew with `TTL + 2·SKEW` and `QUIET − 2·SKEW`), and the direct
skew run `rt_ttl0_q4_s1` stays time-limited.

**The oracle.** `docs/research/probes/recovery-o5-1/oracle.patch` implements this interface. It
is applied only to a temporary copy of the runner (`oracle.py`), so that the tests can be shown to
pass on a correct implementation and to catch both mutations. It is not the implementation, it is
not reviewed as one, and the runner is unchanged.
