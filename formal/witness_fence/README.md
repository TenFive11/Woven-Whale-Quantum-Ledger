# Witness fence model (`WitnessFence.tla`), open item O1

This is a TLA+ model of the P5 witness fence: changes 17 to 32 of
`verification/run_p5_multiheight_testnet.py`. It was written on 2026-11-25 for open item O1 of
`docs/research/woven-maths-current.md`. The module header states each abstraction. In short:

- **Key and witnesses.** One validator key and four witnesses, with threshold 3. The witness
  storage rule is changes 20 and 24: the watermark never goes back, and an equal sequence number
  is a replay only with an equal digest.
- **Operations.** An operation is `(seq, digest)`. Heights are folded into seq, two digests per
  seq, and `MaxSeq = 2` in every config.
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
- **Start-up check.** `verify_continuity`, with the replay that changes 27 and 32 add, is one
  atomic step. `REPLAY_MIN` is the number of witnesses that must already hold the copy's state
  before the replay is sent: 0 for change 27 as first written, 2 for change 32.
- **Registration.** Change 30's query and send are separate steps. `STRAY_REG` adds a third,
  fresh database that only registers, which is the mechanism of `registration_race_probe.py`.
- **`SINGLE_LIVE`.** The second copy may start only after the first has stopped for good, as in
  a restore of the validator from a backup. Without it, both copies may run at once, which is an
  operator's error.
- **`CLONE_MIN_SEQ`.** The clone is taken only once the first copy has recorded at least this
  many operations.
- **Property.** `NoConflict`: one operation per sequence number, across all copies. A stale copy
  that starts and signs its next operation breaks it.

## Run

```sh
formal/tlc/run_core.sh WovenP2_Core.tla p2_1x1_crash.cfg   # once, to fetch tla2tools 1.7.4
WORKERS=4 formal/witness_fence/run.sh WitnessFence.tla cfg/r1_f1_liar_min2.cfg
```

## Results

All runs use TLC 1.7.4 with 4 workers on 2026-11-25, with a symmetry over the witnesses that are
not faulty: `Sym`, which also swaps the two operation values, in the `f*` and `s2_*` configs, and
`SymW` in the `r*` configs. The `r*` configs use `SPLIT_OPS` (each copy asks for its own value
only). The `r_*` comparison configs also switch off crash and resend, and say so; reductions only
remove behaviours. The configs are in `cfg/`, and each row's name is its file.

| Config | Witness faults | Copies | Rule | Result |
|---|---|---|---|---|
| `r1_f1_liar_min2` | w4 lies | c1 live; c2 a clone at any time or a fresh database; both may run at once; crash, resend and a stray registration allowed; MaxSeq 1 | change 32 | **Safe. Complete:** 1,680,554 distinct states, depth 29, 52 s |
| `r1_f1_wipe_restore_min2` | w4 is wiped and restored at will | same | change 32 | **Safe. Complete:** 8,308,268 distinct states, depth 35, 5 min 23 s |
| `r_f1_liar_min2` | w4 lies | same, MaxSeq 2 | change 32 | No violation in 40 min; **not complete**: 60,934,921 distinct states, depth 32, 4,651,737 queued |
| `r1_f1_liar_min0`, `r1_f1_wipe_restore_min0` | as the two complete rows above | same, MaxSeq 1 | change 27 as first written | **Safe. Complete:** 1,680,554 and 8,308,268 distinct states, the same counts as under change 32. With one faulty witness and one operation the replay rule never changes an outcome, as Lemma 3 of the maths document argues |
| `r_wipe_stray_after1_min0` | w3, w4 wiped | single live (c2 replaces c1); clone after c1's first operation; stray registration; no crash or resend; SPLIT_OPS | change 27 as first written | **Violated**, 25-state trace: the registration race of `registration_race_probe.py` (below) |
| `r_wipe_stray_after1_min2` | same | same | change 32 | **Safe. Complete:** 718,999 distinct states, depth 29, 15 s |
| `r_restore_min2` | w3, w4 restored | single live; clone at any time | change 32 | **Violated**, 16-state trace: the exact-restore residual of the maths document §5.7 (below) |
| `s2_wipe_stray_min0` | w3, w4 wiped | single live; clone at any time; stray registration; full model (crash, resend, both operations) | change 27 | **Violated**, 20-state trace: a copy taken at the registration state; the stray registration puts that exact state back on the wiped witnesses, so it starts with three holders and no replay. Change 32 does not cover it (below) |
| `s2_wipe_stray_min2` | same | same | change 32 | **Violated**, 20-state trace (`results/s2_wipe_stray_min2.out`, found after 44,385,133 distinct states, 15 min): w2 never leaves the registration state, w3 and w4 are wiped and the stray registration lands on both, so the copy at the registration state has three exact holders and starts with no replay |
| `f2_wipe_min0`, `f2_restore_min2` | w3, w4 wiped, or restored | two live copies at once; full model | either | **Violated**, 15- and 17-state traces: two copies at one state; w3 and w4 back c1's operation, then lose it, then back c2's. Two forgetful witnesses break the 3-of-4 overlap whatever the replay rule |
| `r_f1_liar_nobind`, `f1_liar_nobind` | w4 lies | two live copies | no digest binding (negative control for change 24) | **Violated**, 13-state traces: both copies get a different operation backed at seq 1 |


## What this does and does not show

- **With one faulty witness of any kind** (it lies, or it is wiped and restored at will), the fence keeps one operation per sequence number in every case the model has. That covers two live copies at once, a stale clone, a fresh database, crashes, resent requests, a stray registration and late or lost messages, at one operation per copy. The check is complete. At two operations the lying-witness run is bounded only (60.9 million states, no violation, not complete).
- **Change 32 closes the registration race; change 27 as first written did not.** The pair `r_wipe_stray_after1_min0` and `r_wipe_stray_after1_min2` differ only in `REPLAY_MIN`. The old rule's 25-state trace:
  1. A fresh database's registration query passes.
  2. c1 signs seq 1, the clone is taken, and c1 signs seq 2.
  3. w3 and w4 are wiped, and the late registration lands on them.
  4. The stale clone has one holder of its state. The old rule replays to the two registration-only witnesses, reaches three, starts and signs a different seq 2.

  With change 32 the same configuration is safe and complete.
- **What stays open, all with two faulty witnesses:**
  - two witnesses restored to exactly a stale copy's state, with the one honest witness still at that state (`r_restore_min2`, the maths document's §5.7 residual);
  - a copy taken at the registration state, whose exact state a stray registration puts back on two wiped witnesses (`s2_wipe_stray_min0`). No replay is involved, so no replay rule can help. This is new, found by the model, and belongs to the same residual;
  - two live copies at once with two forgetful witnesses (`f2_*`). The 3-of-4 overlap argument needs at most one witness that forgets.

  All three need two faulty witnesses. Only a monotonic anchor that a restore or a wipe cannot roll back (open item O5) would close them.
- **The model also confirms change 24.** Without digest binding, one lying witness lets two live copies sign different operations at one sequence number (`*_nobind`).
- **What the model is not:**
  - it does not cover liveness;
  - it does not model the signer's vote rules or heights;
  - it is a model of the code, written separately from it. Its correspondence to `verify_continuity`, `register_key` and the witness storage rule rests on reading, and the tests in `verification/` check the code;
  - the reductions marked in the table only remove behaviours. A pass under them is a pass of the reduced model.
