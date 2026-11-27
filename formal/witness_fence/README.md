# Witness fence model (`WitnessFence.tla`), open item O1

This is a TLA+ model of the P5 witness fence: changes 17 to 35 of
`verification/run_p5_multiheight_testnet.py`. It was written on 2026-11-25 for open item O1 of
`docs/research/woven-maths-current.md`. The module header states each abstraction. In short:

- **Key and witnesses.** One validator key and four witnesses, with threshold 3. The witness
  storage rule is changes 20 and 24: the watermark never goes back, and an equal sequence number
  is a replay only with an equal digest.
- **Operations.** An operation is `(seq, digest)`. Heights are folded into seq, two digests per
  seq; `MaxSeq` is 1 in the `x1_*` and `r1_*` configs and 2 in the others.
- **Copies.** `c1` is live from the start. `c2` is either a clone of `c1`'s database (a stale
  copy, or a second live copy) or a fresh database that must register. Both copies may crash and
  restart.
- **Messages.** Witness requests are delivered in any order, late or never. A request still in
  flight to a witness is lost when that witness is wiped or restored.
- **Faulty witnesses.**
  - Liars back everything and agree with every query.
  - Wipers lose their database.
  - Restorers are put back to any value any witness has held, at a sequence number not above
    their own.
- **Start-up check.** `verify_continuity` and its repair are one atomic step, reading every
  witness. Two rules can be chosen. `EXACT = TRUE` is change 35 (O1-32B): the recorded state and
  the pending request are counted apart, each by exact value, and one of them (the pending
  request first) that two witnesses hold exactly is sent to the honest witnesses behind it.
  `EXACT = FALSE` is the pooled count of changes 25 to 32, and then `REPLAY_MIN` is the number of
  holders the replay of the recorded state needs: 0 for change 27 as first written, 2 for change 32.
- **Registration.** Change 30's query and send are separate steps. `STRAY_REG` adds a third,
  fresh database that only registers, which is the mechanism of `registration_race_probe.py`.
- **`SINGLE_LIVE`.** The second copy may start only after the first has stopped for good, as in
  a restore of the validator from a backup. Without it, both copies may run at once, which is an
  operator's error.
- **`CLONE_MIN_SEQ`.** The clone is taken only once the first copy has recorded at least this
  many operations.
- **Properties.**
  - `NoConflict`: one operation per sequence number among the signed ones, across all copies. A
    stale copy that starts and signs its next operation breaks it.
  - `SignedBacked`: every signed operation was backed (three receipts).
  - `NoConflictBacked`: no two operations at one sequence number were both backed, whether or
    not anyone signed them. Receipts are kept in `acc`, apart from what a copy records, so a
    crash does not erase them. This is a one-fault property: with two witnesses that forget, or
    without digest binding, it fails (below). It is checked only in the configs with at most one
    faulty witness.

## Run

```sh
formal/tlc/run_core.sh WovenP2_Core.tla p2_1x1_crash.cfg   # once, to fetch tla2tools 1.7.4
WORKERS=3 formal/witness_fence/run.sh WitnessFence.tla cfg/x1_f1_liar.cfg
```

## Results

All runs use TLC 1.7.4 with 3 workers, on 2026-11-25 and 2026-11-26, on `WitnessFence.tla` with
SHA-256 `16fe5f95a954e461...` (commit `3a62b8e`). Each log is in `results/<config>.out`, with the
module hash in its first line. Symmetry is over the witnesses that are not faulty: `Sym`, which
also swaps the two operation values, or `SymW` with `SPLIT_OPS` (each copy asks for its own value
only). Configs marked *reduced* also switch off crash and resend. Reductions only remove
behaviours: a violation under them is a violation of the full model, and a pass is a pass of the
reduced model only. With several workers TLC's trace is not always the shortest, so trace
lengths can differ between runs.

**One faulty witness**: c1 live; c2 a clone at any time, or a fresh database; both may run at
once; crash, resend and a stray registration allowed; one operation per copy. Every invariant is
checked, `NoConflictBacked` included.

| Config | Witness fault | Rule | Result |
|---|---|---|---|
| `x1_f1_liar` | w4 lies | change 35 | **Safe. Complete:** 2,614,182 distinct states, depth 29 |
| `r1_f1_liar_min2`, `r1_f1_liar_min0` | w4 lies | change 32, change 27 | **Safe. Complete:** 2,724,702 each, depth 29 |
| `x1_f1_wipe_restore` | w4 wiped and restored at will | change 35 | **Safe. Complete:** 15,797,830, depth 37 |
| `r1_f1_wipe_restore_min2`, `_min0` | same | change 32, change 27 | **Safe. Complete:** 16,656,892 each, depth 35 |
| `x_f1_liar` | w4 lies, two operations per copy | change 35 | No violation in 40 min; **not complete**: 52,268,470 distinct states, depth 23, 15,361,150 queued |
| `r_f1_liar_min2` | same | change 32 | On the module before the receipt history (4 workers): no violation in 40 min; **not complete**, 60,934,921 distinct states, depth 32, 4,651,737 queued. Its rerun on this module was cut off by a container restart and is not recorded |

**Two faulty witnesses, and the negative controls.** `NoConflict` and `SignedBacked` are checked.

| Config | Witness faults | Copies | Rule | Result |
|---|---|---|---|---|
| `x_wipe_stray_after1` | w3, w4 wiped | single live; clone after c1's first operation; stray registration; no crash or resend; SPLIT_OPS | change 35 | **Safe. Complete:** 1,871,603, depth 31 |
| `r_wipe_stray_after1_min2` | same | same | change 32 | **Safe. Complete:** 1,822,543, depth 31 |
| `r_wipe_stray_after1_min0` | same | same | change 27 as first written | **Violated**, 25 states: the registration race of `registration_race_probe.py` |
| `x_restore`, `r_restore_min2` | w3, w4 restored | single live; clone at any time | change 35, change 32 | **Violated**, 16 states: the exact-restore residual (maths §5.7) |
| `xs2r_wipe_stray`, `s2r_wipe_stray_min2`, `s2r_wipe_stray_min0` | w3, w4 wiped | single live; clone at any time; stray registration; *reduced* | change 35, change 32, change 27 | **Violated**, 20 states each: a copy at the registration state, with one honest witness never past it and the stray registration landing on both wiped witnesses, has three exact holders and starts with no repair |
| `xs2_wipe_stray` | same | same, full model (crash, resend, both operations) | change 35 | No violation in 40 min; **not complete** (96,751,351 distinct states). The reduced run above shows the violation |
| `xf2_restore`, `f2_restore_min2` | w3, w4 restored | two live copies at once; full model | change 35, change 32 | **Violated**, 15 states |
| `f2_wipe_min0` | w3, w4 wiped | same | change 27 | **Violated**, 15 states |
| `r_f1_liar_nobind`, `f1_liar_nobind` | w4 lies | two live copies | no digest binding (negative control for change 24) | **Violated**, 13 states |

**`NoConflictBacked` with two faulty witnesses** (`results/*.backed.out`; these runs checked it
before it was scoped to one-fault configs): violated under every rule. In
`x_wipe_stray_after1.backed` (19 states), c1's request at seq 2 is delivered to w1, w3 and w4
after c1 has stopped and c2 has started, so it is backed but never signed. Then w3 and w4 are
wiped, and c2's own operation at seq 2 is backed by w2, w3 and w4. Only one of the two is ever
signed, so `NoConflict` holds; the 3-of-4 overlap for backing needs at most one witness that
forgets. `x_restore.backed` and `r_restore_min2.backed` (14 states) and
`r_wipe_stray_after1_min{0,2}.backed` (19 states) are the same kind.

`s2_wipe_stray_min0`, `s2_wipe_stray_min2` (full model, changes 27 and 32) were run on the module
before the receipt history: violated, 20 states. Only the second run's log was kept
(`results/s2_wipe_stray_min2.before-receipts.out`); the first was run before logs were committed
and was not repeated on this module (its reduced form `s2r_wipe_stray_min0` was).

## What this does and does not show

- **With one faulty witness of any kind** (it lies, or it is wiped and restored at will), every
  rule keeps one signed operation per sequence number and never backs two, in every case the
  model has. That covers two live copies at once, a stale clone, a fresh database, crashes,
  resent requests, a stray registration and late or lost messages, at one operation per copy.
  The check is complete. Lemma 3 of the maths document says the replay rule cannot change this,
  and the counts agree (changes 27 and 32 give identical state counts; change 35 differs, because
  its repair can send the pending request).
- **The registration race is closed by changes 32 and 35, not by change 27**, in the
  configuration of the probe (single live, clone after the first operation, no crash or resend).
- **What stays open, all with two faulty witnesses, under every rule including change 35:**
  - two witnesses restored to exactly a stale copy's state (`x_restore`);
  - a copy at the registration state that a stray registration refills on two wiped witnesses
    (`xs2r_wipe_stray`); no repair is involved, so no counting rule can help;
  - two live copies at once with two witnesses that forget (`xf2_restore`, `f2_*`);
  - two operations backed at one sequence number, even when only one is signed (`*.backed`).
  Only an anchor that a restore or a wipe cannot roll back closes these (open item O5).
- **The model also confirms change 24.** Without digest binding, one lying witness lets two live
  copies sign different operations at one sequence number (`*_nobind`).
- **What the model is not:**
  - it does not cover liveness, so change 35's wait (two at the recorded state, one at the pending
    request, one silent) is not a property here: the Python tests and the crash matrix cover it;
  - the start-up check and its repair are one atomic step, every witness answers and every repair
    is delivered. Distinct reply kinds (unasked, in flight, refused) and writes landing between
    the query and the repair are not modelled;
  - it does not model the signer's vote rules or heights;
  - it is a model of the code, written separately from it. Its correspondence to
    `verify_continuity`, `register_key` and the witness storage rule rests on reading, and the
    tests in `verification/` check the code.

## The anchor (`WitnessAnchor.tla`, open item O5, 2026-11-26)

`WitnessAnchor.tla` is this model under change 35 with change 36, a rollback-resistant anchor
per witness (design: `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`; maths
§5.10). It is a separate module, so the results above keep their module hash. Each witness has a
database (`db`), which wipes and restores reach, and an anchor (`anch`), which they do not; every
answer and storage decision reads the anchor. Switches:

- `ANCHOR = FALSE` makes the module the change-35 model again: the `ac_*` controls, which must
  reproduce the residuals above;
- `ANCHOR_ROLLBACK = TRUE` lets wipes and restores reach the anchor too (an anchor kept in
  rollbackable storage): a negative control;
- `Replacers` lose their anchor and are re-enrolled under generation 1, unseeded (silent) until
  seeded; `SEED_ALL = FALSE` seeds on two of the other three instead of all three: a negative control.

Properties: `NoConflict`, `SignedBacked` and `NoConflictBacked` as above (backing now counts
receipts of the witnesses' current generations; `SignedBacked` counts any), and `NeverForgets`:
an honest anchored witness that kept its anchor never holds an older value than one it gave a
receipt for.

```sh
WORKERS=3 formal/witness_fence/run.sh WitnessAnchor.tla cfg/an1_liar_replace.cfg
```

Module SHA-256 `6e2e060a428f31a5...`, TLC 1.7.4, 3 workers, 2026-11-26. `an_*`: anchored; `ac_*`:
the same configuration unanchored.

| Config | Faults | Copies | Result |
|---|---|---|---|
| `an_restore` / `ac_restore` | w3, w4 restored to any older value | single live; clone at any time; no crash or resend; SPLIT_OPS (as `x_restore`) | **Safe, complete** (179,443 distinct states, depth 21) / **violated**, `NoConflict`, 16 states (the exact-restore residual) |
| `an_s2r_wipe_stray` / `ac_s2r_wipe_stray` | w3, w4 wiped; stray registration | single live; clone at any time; *reduced* | **Safe, complete** (1,976,048, depth 26) / **violated**, `NoConflict`, 20 states (the stray-refill residual) |
| `an_f2_restore` / `ac_f2_restore` | w3, w4 restored | two live copies at once, fresh database, crash, resend; full model | No violation in 40 min, **not complete** (69,634,978 distinct states, 28,922,042 queued; TLC's progress counter reached 20, but with 3 workers the search order is not strictly breadth-first, so no depth bound is claimed) / **violated**, `NoConflict`, 15 states, as `xf2_restore` above. (The log first committed for `ac_f2_restore`, in 77ff9d7, held only its exit line: the file was deleted while TLC wrote to it. It was rerun on the same module.) |
| `an_f2r_restore` / `ac_f2r_restore` | w3, w4 restored | two live copies at once; no fresh database, crash or resend; SPLIT_OPS; *reduced* | **Safe, complete** (130,441, depth 20) / **violated**, `NoConflict`, 15 states |
| `an_f2r_wipe_stray` / `ac_f2r_wipe_stray` | w3, w4 wiped; stray registration | the same, *reduced* | **Safe, complete** (1,409,572, depth 25) / **violated**, `NoConflict`, 15 states |
| `an1_f2_wipe_restore` | w3, w4 wiped and restored at will | full model, one operation per copy | No violation in 40 min, **not complete** (54,927,684 distinct states, 7,292,852 queued) |
| `an1_liar_replace` | w4 lies; w3 replaced and re-enrolled | full model, one operation per copy | **Safe, complete** (37,618,856, depth 38; every property, `NoConflictBacked` and `NeverForgets` included) |
| `an_rollback_restore` | as `an_restore`, the anchor rolled back too | | **Violated**, `NoConflict`, 16 states: the result rests on the anchor's assumption |
| `an1_liar_replace_seed2` | as `an1_liar_replace`, seeding on two of three | | **Violated**, `NoConflict`, 15 states: seeding needs every other witness |
| `an1_liar_replace.no-quiet` | as `an1_liar_replace`, on the module before the quiet period (`781fb4ff...`) | | **Violated**, `NoConflictBacked`, 13 states (below) |

**What the model found.** On the first version of the module, a replaced witness's old receipts
stayed in the copies' hands. In `an1_liar_replace.no-quiet` (13 states), c1 holds receipts for
`(1, a)` from w3 (old generation) and the liar; w3 is replaced and seeded at the registration
state, which is correct at that moment; then c2's `(1, b)` is backed by w1, the seeded w3 and the
liar, and w2 completes `(1, a)`. In the code a copy counts receipts only within one exchange round
(at most 2.5 s), so the fix is a quiet period: a re-enrolled witness takes no seed for 5 s
(`ANCHOR_REENROLL_QUIET_S`). In the model, `Replace` removes the old receipts from every copy's hand.

**What this shows.**
- With anchored witnesses, two witnesses that are restored, or wiped with a stray registration,
  no longer break `NoConflict` or `NoConflictBacked`; the same configurations without the anchor
  do. Each such run is complete in a configuration without crash or resend, each copy asking for
  its own operation: one live copy at a time (`an_restore`, `an_s2r_wipe_stray`), and two live
  copies at once (`an_f2r_*`); their `ac_` controls are violated. In the full model with two live copies the anchored runs are bounded
  only (no violation in 69.6 and 54.9 million states). The anchor turns a forgetting witness into
  an honest one with a cold cache.
- One liar together with a replaced, re-enrolled witness is safe in the full model at one
  operation per copy, two live copies and crashes included.
- The result depends on the anchor not rolling back (`an_rollback_restore`) and on seeding from
  every other witness (`an1_liar_replace_seed2`).
- **Not shown:** two operations per copy in the full model; two replaced witnesses (seeding is
  impossible, so the model only shows they stay silent); liveness; the seeding read is one atomic
  step (in the code, nonce-bound answers that only go forward).

## Recovery (`WitnessRecovery.tla`, open item O5.1, research only, 2026-11-26 and 27)

`WitnessRecovery.tla` is change 35 with the anchor and the proposed (2,1) recovery as separate
steps (design: `docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md`): `StartCheck`
authorises when the answers are exactly `R, R, J`, one silent, and change 35 neither starts nor
repairs; `DeliverRec` applies `J` at an `R`-holder only while it still holds exactly `R` (or replays
exact `J`), at the authorised generation; `RecDone` starts only on three exact receipts for `J`. New
against `WitnessAnchor.tla`: witnesses can be down (`MAX_DOWN = 1`) holding anything, and a liar
gives one answer per check. Registration is left out (the key starts registered). Module SHA-256
`bff58f9a775b88d7...`, TLC 1.7.4, 3 workers. A run stopped at its cap is **time-limited**: it
found no violation in the states it explored and proves nothing beyond them.

**Reachability** (each named invariant must be violated, to show the case is in the model):

| Config | Shown | Trace |
|---|---|---|
| `rcr_recovers` | a copy recovers: `J` reached one witness, crash, one witness down, answers `R, R, J, silent`, authorise, both `R`-holders apply, three receipts | 9 states |
| `rcr_mid_crash_resumes` | a crash after the first application, then the same `J` resumes (through change 35's repair: two exact holders, the `R`-holder behind) | 9 states |
| `rcr_silent_ahead` | **does not show what it was meant to** (contract review of c19f501): its invariant reads the current down set, and in its trace the authorisation is made with no witness down (the liar is the silent one, holding `R`); the witness that had answered `J` goes down afterwards | 6 states |
| `rck_silent_honest_ahead` | (`WitnessRecoveryChecks.tla`) authorisation while the witness that did not answer is an honest one, down, holding a state newer than `R`: `J` reached two witnesses and one of them is down | 7 states |
| `rck_silent_conflict` | (`WitnessRecoveryChecks.tla`) the same, the down witness holding the other live copy's operation at `J`'s sequence number, unseen | 10 states |

**Controls** (each must fail):

| Config | Removed | Result |
|---|---|---|
| `rcx_liar_nocheck` | the recipient check (a recipient overwrites whatever it holds) | `NeverForgets` violated, 13 states |
| `rcx_liar_need2` | three receipts (a start on two) | `SignedBacked` violated, 7 states |
| `rcx_restore_noanchor` / `_norec` | the anchor, two restored witnesses; recovery on / off | `NoConflict` violated, 16 states, **both**: the trace does not use recovery (it is change 35's exact-restore residual) |
| `rcx_1restore_noanchor` / `_norec` | the anchor, one restored witness; recovery on / off | both time-limited, no violation: on 60,669,405 distinct states (29,146,727 queued), off 38,641,037 (13,241,688 queued). **Inconclusive**: no evidence that the recovery is weaker than change 35 here, and no proof that it is not |

**Safety** (`NoConflict`, `SignedBacked`, `NoConflictBacked`, `NeverForgets`, `StartOnThree`,
`RecoveredUnique`):

| Config | Faults and copies | Result |
|---|---|---|
| `rcq_honest` | none; one live copy at a time, clone, crash, resend, a down witness; one operation per copy | **Safe, complete** (11,284,066 distinct states, depth 41) |
| `rc_honest` | the same, two operations per copy | time-limited: 38,689,356 distinct states, 16,694,387 queued |
| `rcq_liar` | one liar; one live copy; one operation | time-limited: 40,850,877, 13,883,801 queued |
| `rcq_liar_two_live` | one liar; two live copies; one operation | time-limited: 30,223,065, 15,993,328 queued |
| `rcq_liar_two_live_noresend` | the same without resend | time-limited: 30,253,249, 15,376,672 queued |
| `rcq_restore_two_live` | two restored witnesses; two live copies; one operation | time-limited: 64,162,928, 33,311,270 queued |
| `rc2_restore_noresend` | two restored witnesses; one live copy; two operations; no resend | time-limited: 44,780,736, 21,387,643 queued (rerun: a container restart cut the first run, whose partial log was discarded) |
| `rc2_liar_noresend` | one liar; one live copy; two operations; no resend | time-limited (20 min cap): 10,526,785, 5,185,762 queued |

`StartOnThree` restates the model's start guards and `RecoveredUnique` follows from `NoConflict`
(a recovered `J` is signed): they catch modelling mistakes only. `ReceiptsAreReal` and
`RecoveryStartsOnItsReceipts` nearly restate the bookkeeping too (a counted receipt is one that adds
its `acc` entry, and `startW` is the receipt set), so they check the model's bookkeeping, not the
design. `WitnessRecoveryChecks.tla` identifies the witness silent at authorisation by using that a
down witness's answer cannot change; its comment says "a witness that is down cannot change", which
is too broad. The check is not sound in general: while an authorisation is held, a down witness
can come up, take a request and go down again, and a replaced witness can be seeded while down
(and leaves `rcptJ`), so the invariant can fire without the case it names. It is a reachability
check, so each trace must be read: in both `rck_silent_*` traces the authorisation is the last
step, and the silent witness went down before it (state 5 of 7; state 9 of 10) and never came back
up, so they show the case. (Wipes and restores, with the anchor, change only the database, which
no answer reads.) Two more runs:

| Config | Faults and copies | Result |
|---|---|---|
| `rck_honest_receipts` | (`WitnessRecoveryChecks.tla`) as `rcq_honest`, plus `ReceiptsAreReal` and `RecoveryStartsOnItsReceipts` | **Safe, complete** (11,284,066 distinct states, depth 41, the same state space) |
| `rcq_replace` | one replaced and re-seeded witness; one live copy; one operation | time-limited: 40,706,295, 11,580,166 queued |
| `rc1_liar_replace` | one liar and one replaced witness; one operation | time-limited (20 min cap): 17,203,048, 8,387,851 queued |

Only `rcq_honest` completes, and `rck_honest_receipts` on the same state space. Every run with a
liar, with two restored or replaced witnesses or with two operations per copy ran out of time: no violation in tens of millions of states each, which is
evidence, not proof. The cost is the state the rule adds to change 35's model (a down witness that
may hold anything, the authorisation, the recovery messages and receipts), multiplied by a liar's
free answers and acknowledgements.
