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
`RECOVERY_RESUMED` diagnostic; tests first (the 42-wait case on real processes, every
precondition's negative case, a crash between the applications); an anchored crash matrix whose
42 waits become starts.
