# M4 research model: the effect-mediated validator signer

Owner option of 2026-12-07, "Python model now", on branch `m4-effect-signer`, branched from
1dd0d23. The M3 branch stays parked at 1dd0d23. This is research only, under RESEARCH_GO /
ENGINEERING_GO / PRODUCTION_NO_GO. M3 is OPEN and stays the sole promotion priority.
M3-RES-REG-DOMAIN stays OPEN. Nothing here changes `kernel/`, the pinned runner, Receipt-2,
protocols 2 and 3, signed receipt bytes or any existing check.

Labels:
- **Measured**: a named test or a recorded run.
- **Argued**: read from source.
- **Open**: not done.

"No violation" below always means: no violation in a complete search within the stated bounds. It
is not a proof for unbounded rounds or values.

## 1. What it is

| File | Role |
|---|---|
| `verification/m4_signer/abstract_core.py` | One honest validator of `formal/formal_p2_corrected/WovenP2_Core.tla`, transcribed action by action with line numbers. `UNLOCK_ENABLED = TRUE`, `UNSAFE_UNLOCK = FALSE`, `CRASH_ENABLED = TRUE` |
| `verification/m4_signer/effect_signer.py` | The concrete signer, a state machine over nine effects: Admit (P0 to P4), PersistIntent (D1), Attest (D2 and D4), PersistAuthorizedSlot (D6), SignAndRelease (D5 and D7), RetransmitExact, AdvanceRound, Crash and Restart. It holds 35 planted mutations. `GUARDS` classifies every refusal site as a mutation, a probe (section 2.2.1) or a structural precondition, and the suite checks that inventory against the source. It imports none of the core's guards |
| `verification/m4_signer/search.py` | Exhaustive breadth-first search, with a monitor that checks every edge |
| `verification/m4_signer/receipts.py` | Symbolic receipt sets for the search. A domain-bound receipt preimage, signed with real Ed25519 |
| `verification/m4_signer/provisioning.py` | The per-(D, W, V, G, P) witness-key inventory check |
| `verification/test_m4_effect_signer.py` | The suite: 26 tests |
| `summary.json` | The recorded search result. The suite compares a fresh run with it |
| `red.out`, `green.out` | The failing-first run (85b5831, before the model existed) and the passing run |
| `redundant_guards.py`, `redundant-guards.out` | The search with each probe-classified guard removed (section 2.2.1) |

Run: `python3 -I verification/test_m4_effect_signer.py`, from a temporary directory. It takes
about 3 minutes on 4 CPUs. The model has no `assert`, so `python3 -O` gives the same results; the suite
checks this. The suite is not in CI: hosted CI is billing-blocked (Gate C), and adding a job is
outside this task.

### 1.1 The search

A search state is (signer, QC environment, ghost).
- **Signer.** The durable slots and journal row, and the memory: up or down, quarantined, round,
  lock, highest signed round, the one pending request and its stage, and the last completion.
- **QC environment.** The prevote QCs that exist, as (round, value) pairs. It starts empty and
  grows one pair per edge. Every subset is therefore reached, in every order, interleaved with
  every signer step. The environment may hold QCs for both values in one round, which the core's
  quorums exclude. This over-approximates the other signers; more environments only make the
  check stronger.
- **Ghost.** The core's local state for this validator, the operations that reached the journal
  or a witness for each sequence number, the linearized operations, and the operations for which
  an Attest edge accepted a receipt set that the monitor's own check backs. An operation leaves
  that last set when its slot is recorded.

The edges from every state are:
- every request (phase, value in {A, B, Nil}, unlock round in {-1} ∪ Rounds);
- the three outcomes of each durable write: OK, UNCERTAIN with the write landed, and UNCERTAIN with
  it lost. Either UNCERTAIN outcome quarantines the process;
- ten receipt sets;
- release;
- every later round;
- a crash from every running state;
- an operator restart;
- a duplicate completion event;
- a new QC.

**Linearization.** A vote takes effect in the core when its journal row lands. At that edge the
monitor applies the matching honest action of the core to the ghost:
- `HonestPrevoteValue`;
- `HonestPrevoteNil`;
- `HonestPrecommitAndLock`;
- `HonestPrecommitNil`.

If the action is not enabled, or the vote is at another round than the core's, the edge is a
REFINEMENT violation. The other edges map as follows:

| Concrete edge | Core action |
|---|---|
| AdvanceRound | `HonestAdvanceRound` |
| Crash | `CrashToQuarantine` (a stutter if the core is already quarantined) |
| Restart | `ResumeIncompleteHeight` at the restart floor (a stutter if the floor is past the last round; the core then stays quarantined) |
| Every other edge | a stutter |

**Checks on every edge** (violation codes):

| Code | What it catches |
|---|---|
| REFINEMENT | above |
| JOURNAL_FIRST | a request reaches the witnesses while its journal row is not durable (I1) |
| ONE_OP_PER_SEQ | two operations under one sequence number reached the journal or a witness (I10) |
| RESUME_LOST | a linearized vote is neither recorded nor in the durable journal, so the signer cannot resume it unchanged (I1, G2 and G3) |
| SLOT_UNIQUE | two different records for one slot (I5) |
| UNBACKED | the signer accepts a receipt set that the monitor's own exact-tuple check does not back, or records a slot for an operation with no such backed set accepted on an earlier Attest edge (I4) |
| RELEASE_UNSEALED | a released operation that is not durably recorded (I6 and I8) |
| RELEASE_QUARANTINED | a release while the process is quarantined |
| QUARANTINE_EFFECT | any other effect of the signer (admit, a durable write, attest, a round change) while the process is quarantined. A crash ends quarantine, and environment events are not effects of the signer |
| ALPHA | at a quiescent point (up, not quarantined, nothing pending, the core not quarantined), the signer's round, step, lock or highest signed round differs from the core's. This is an executable fragment of the abstraction function α_S of R1-S.0 |

## 2. Results

### 2.1 Baseline (Measured: `Baseline`, `summary.json`)

Values {A, B}, one validator, one height.

| Rounds | States | Edges | Complete | Violations | ALPHA comparisons |
|---|---|---|---|---|---|
| {0, 1} | 27,504 | 149,352 | yes | none | 5,120 |
| {0, 1, 2} | 976,560 | 6,179,384 | yes | none | 181,168 |

Every honest action of the core is linearized at least once. With three rounds, the counts are:

| Action | Count |
|---|---|
| HonestPrevoteValue | 41,920 |
| HonestPrevoteNil | 22,016 |
| HonestPrecommitAndLock | 19,920 |
| HonestPrecommitNil | 32,544 |
| HonestAdvanceRound | 6,624 |
| CrashToQuarantine | 532,792 |
| ResumeIncompleteHeight | 30,080 |

The suite also requires each of the following to be reached:
- a prevote by the unlock proof (5,696) and a precommit by it (1,424);
- a restart with a journalled vote (94,800);
- a restart past the last round (112,824);
- an exact retransmit (68,736);
- a duplicate completion (464,024).

Every write outcome is exercised. Each of the eight bad receipt sets is offered and refused
(143,208 times each), and the two good sets are never refused.

### 2.2 Mutations (Measured: `Mutations`, `summary.json`)

Each mutation is searched with three rounds, stopping at the first occurrence of its expected
code. The table gives the codes found up to that point, the length of the shortest trace and the
states explored. The traces are in `summary.json`.

| Mutation | Expected | Found | Trace | States |
|---|---|---|---|---|
| `admit_outside_rounds` | REFINEMENT | REFINEMENT | 9 | 8,340 |
| `advance_not_later` | REFINEMENT | REFINEMENT | 1 | 1 |
| `advance_while_pending` | REFINEMENT | REFINEMENT | 3 | 68 |
| `attest_before_journal` | JOURNAL_FIRST | JOURNAL_FIRST | 2 | 8 |
| `certificate_unverified` | REFINEMENT | REFINEMENT | 7 | 3,329 |
| `duplicate_completion_clears_journal` | RESUME_LOST | RESUME_LOST | 8 | 5,373 |
| `intent_stage_unchecked` | REFINEMENT | REFINEMENT | 5 | 1,083 |
| `lock_rule_ignored` | REFINEMENT | REFINEMENT | 14 | 44,828 |
| `one_pending_skipped` | ONE_OP_PER_SEQ | ONE_OP_PER_SEQ, REFINEMENT, RESUME_LOST | 4 | 295 |
| `precommit_prevote_mismatch` | REFINEMENT | REFINEMENT | 8 | 4,215 |
| `precommit_unlock_unchecked` | REFINEMENT | REFINEMENT | 20 | 185,888 |
| `precommit_without_own_prevote` | REFINEMENT | REFINEMENT | 2 | 11 |
| `precommit_without_qc` | REFINEMENT | REFINEMENT | 7 | 3,329 |
| `prevote_certificate_unverified` | REFINEMENT | REFINEMENT | 14 | 44,828 |
| `proof_for_locked_value_accepted` | REFINEMENT | REFINEMENT | 14 | 44,828 |
| `proof_without_lock_accepted` | REFINEMENT | REFINEMENT | 2 | 9 |
| `quarantine_ignored` | QUARANTINE_EFFECT | QUARANTINE_EFFECT | 3 | 66 |
| `quarantine_release_bypass` | RELEASE_QUARANTINED | RELEASE_QUARANTINED | 5 | 853 |
| `receipt_domain_unchecked` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_generation_unchecked` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_op_digest_unchecked` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_policy_unchecked` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_roster_unchecked` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_seq_unchecked` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_threshold_two` | UNBACKED | UNBACKED | 3 | 65 |
| `receipt_witnesses_not_distinct` | UNBACKED | UNBACKED | 3 | 65 |
| `release_before_seal` | RELEASE_UNSEALED | RELEASE_UNSEALED | 4 | 294 |
| `restart_floor_not_above_max` | REFINEMENT | REFINEMENT | 4 | 295 |
| `restart_ignores_journal` | ONE_OP_PER_SEQ | ONE_OP_PER_SEQ, REFINEMENT, RESUME_LOST | 6 | 1,841 |
| `seal_without_receipts` | UNBACKED | UNBACKED | 3 | 65 |
| `slot_check_skipped` | SLOT_UNIQUE | ONE_OP_PER_SEQ, REFINEMENT, SLOT_UNIQUE | 9 | 8,553 |
| `uncertain_intent_as_ok` | JOURNAL_FIRST | JOURNAL_FIRST | 3 | 66 |
| `uncertain_seal_as_ok` | RELEASE_UNSEALED | ALPHA, RELEASE_UNSEALED | 5 | 853 |
| `unlock_round_below_lock` | REFINEMENT | REFINEMENT | 16 | 74,860 |
| `unlock_round_not_below_current` | REFINEMENT | REFINEMENT | 15 | 58,081 |

Notes:
- `certificate_unverified` and `precommit_without_qc` stop on the same shortest trace, a value
  precommit with no QC. The first also disables the unlock-proof certificate check; that path is
  longer, so a stop at the first REFINEMENT does not show it.
- `unlock_round_below_lock` needs three rounds: a lock at round 1, then an unlock proof from round
  0 at round 2. That is why mutations run with three rounds.

#### 2.2.1 The guard inventory and the guards without a mutation

`effect_signer.GUARDS` names every refusal site; each code occurs at one site only. Each site is
classified as one of three kinds:
- **Mutation.** One or more planted mutations disable it, and the search detects each one.
- **Probe.** `redundant_guards.py` deletes it and the complete search finds nothing.
- **Structural.** A precondition on the effect's input that the search never violates: a process
  that is down, a phase other than PV or PC, a step with no pending or completed operation, a
  crash of a process that is down or a restart of one that is up.

`test_every_refusal_site_is_classified` checks this inventory against the source and the
probe's case list. The receipt checks inside `backed()` are not refusal sites; each has its own
mutation.

The probe (Measured: `redundant-guards.out`) works on copies of `effect_signer.py`. It removes one
probe-classified guard at a time and runs the complete three-round search, with the monitor
unchanged. The repository's files are not touched. The cases run one after another, because the
largest searches need most of the memory of a 16 GB machine. No case found a violation:

| Guard removed | States | Edges | Time | Violations | Why it is invisible to the monitor (Argued) |
|---|---|---|---|---|---|
| NIL_WITH_PROOF: a Nil prevote with an unlock round | 7,531,224 | 47,525,756 | 566 s | none | `HonestPrevoteNil` takes no unlock round. The only later reader of an own prevote's unlock round is the precommit unlock branch, and it requires the own prevote to be the value. A canonical-form guard |
| PRECOMMIT_WITH_PROOF: a precommit with an unlock round | 15,788,544 | 98,153,216 | 1211 s | none | No precommit action of the core has an unlock round, and nothing reads it. A canonical-form guard |
| ROUND_NOT_ABOVE_LOCK at a precommit | 976,560 | 6,179,384 | 74 s | none | The lock round is never at or above the current round when a precommit is admitted. A lock is set by a precommit at the current round, and that slot is then recorded, so the slot check refuses a second one. A restart puts the round floor above every recorded round. Both of those guards have mutations (`slot_check_skipped`, `restart_floor_not_above_max`) |
| PRECOMMIT_UNLOCK_ROUND: the precommit unlock branch's range and certificate (`lock_r <= own_vr < r`, QC at `own_vr`) | 976,560 | 6,179,384 | 74 s | none | The own prevote for the value was admitted at this round by the prevote's unlock guard, under the same lock: a lock changes only at a precommit, which follows the prevote of its round. QCs never disappear. Dropping the whole branch, `precommit_unlock_unchecked`, is detected |
| PRECOMMIT_UNLOCK_PREVOTE_MISMATCH: an own prevote that is not the value | 976,560 | 6,179,384 | 72 s | none | With two values, an own prevote that is not the value is Nil or the locked value. Neither carries an unlock round (NIL_WITH_PROOF, PROOF_FOR_LOCKED_VALUE), so the range check refuses it. This rests on the bound of two values. Dropping the whole branch, `precommit_unlock_unchecked`, is detected |

These guards stay in the signer as defence in depth. A target implementation must keep them,
because their redundancy rests on this model's other guards and on its bounds.

`python3 -O` gives the same summary (Measured: `OptimizedParity`). Each run is a separate process
under `-I`, so with a fresh hash seed, which also shows that the search order does not depend on
hashing.

### 2.3 Receipts with real Ed25519 (Measured: `DomainBoundReceipts`)

The preimage is a tag, then each field in order:
1. `deployment_domain`;
2. `genesis_roster_digest`;
3. `validator_id`;
4. `witness_id`;
5. `generation`;
6. `sig_policy`;
7. `height`;
8. `seq`;
9. `op_digest`.

Text is a 2-byte length and UTF-8; digests are exactly 32 bytes; integers are 8 bytes big-endian.
`decode` inverts it exactly and refuses anything else. Signatures come from the repository's
RFC 8032 test signer, and the strict Python reference checks them (`verify_spec`).

The suite shows:
- a receipt verifies in its own deployment;
- the same bytes are refused (EQUATION) in another deployment that reuses the same witness keys;
- substituting any one of the nine fields is refused;
- a receipt legitimately issued in the other deployment verifies there.

The preimage therefore gives **replay exclusion across deployments for its own receipts. It does
not give key uniqueness**, and it does not close M3-RES-REG-DOMAIN. The preimage is a research
construction: not an adopted wire format, not Receipt-2 and not protocol 2 or 3.

### 2.4 Provisioning (Measured: `Provisioning`)

Refused:
- one key in two contexts that differ in exactly one component, for each of D, W, V, G and P,
  and in generation and policy together;
- the P5 shared-seed shape: four witness seeds, each used for four validators. This uses
  synthetic seeds; the pinned runner is not read or changed, and the fixture stays a retained
  research exception;
- a policy downgrade across generations of one (D, W, V);
- an unknown policy;
- a duplicate context;
- a preflight that is not a strict signature by the key over the context and the key.

The example inventory of the ruling, 8 validators with 4 witnesses each (32 keys), is accepted. An
upgrade (LEGACY-0 to STRICT-1) is accepted. Each refusal has a mutation that disables it.

**This check enforces nothing in M3 or anywhere else.** It is a candidate provisioning-acceptance
check (`docs/research/m3-int/gate-a-acceptance-2026-12-07.md` section 2).

## 3. Divergences, stated

From the design pasted on 2026-12-07 (the "Open Dev 4" authorization):

| Pasted design | This model | Why |
|---|---|---|
| A Rust crate `kernel/woven-signer` | Python model under `verification/` | The crate cannot be built against the repository's M3 boundary: <ul><li>it calls `ed25519_dalek` and `curve25519_dalek` outside `woven-kernel/src/crypto.rs`;</li><li>it calls `woven_kernel::strict::strict_verify`, which does not exist (the boundary is `strict::verify` over a sealed message-type registry);</li><li>its workspace member list drops `woven-witness`;</li><li>it needs a new signed message type, which is a new format and not authorized.</li></ul> `kernel/woven-kernel/tests/strict_no_bypass.rs` refuses the first two. The owner chose this option |
| Refinement against `prior/m4/signer_model.py` | Refinement against `WovenP2_Core.tla` | That file is not in the repository. The core is the canonical specification |
| Restart refused while a request is pending (citing O5.1) | Restart resumes the journalled request unchanged | This is the reference's G2 and G3 behaviour (`docs/research/m4/architecture-preparation.md` section 4.1). O5.1 is HOLD and is not modelled |
| A Nil vote needs a justification | A Nil vote needs none | The core: `HonestPrevoteNil` and `HonestPrecommitNil` have no evidence guard |
| Claims to close M3-RES-REG-DOMAIN | Does not | The owner keeps it OPEN. Section 2.3 shows why replay exclusion is not uniqueness |

From the pinned reference (Argued, by reading `architecture-preparation.md` section 3.1):
- **Record before sign.** The reference signs in memory, then records (D5 before D6). This model
  records the slot, then signs and releases. Nothing is signed before the slot is durable, so an
  UNCERTAIN record never leaves a signature in memory (gap G5 does not arise).
- **An UNCERTAIN durable write quarantines the process.** Only a crash and an operator restart
  leave quarantine, and the restart reads what actually landed. This is a modelling choice, not a
  reading of the reference, whose signer-database behaviour under power loss (X3) is Open.

## 4. Suite history (failing-first)

1. 85b5831 committed the suite and `red.out` before any model file existed. The run fails at
   import: `ModuleNotFoundError: No module named 'm4_signer'`.
2. Before the model's first run, the mutation search moved from two to three rounds. Analysis
   showed that `unlock_round_below_lock` cannot be reached with two rounds.
3. After the first runs:
   - the two `-O` parity subprocesses run concurrently, and the parity test also checks the
     three-round baseline;
   - `alpha_checked` coverage is required, so that ALPHA cannot pass vacuously.

   Both changes strengthen the suite; none weakens a check.
4. The ghost no longer keeps the set of released operations. Release is checked on the edge that
   makes it, and no check read the set. This took the two-round search from 46,864 to 24,928 states
   and made the three-round search fit (886,656 states, about 1 minute).
5. The contract review of 6303853 found that "one mutation per guard" overstated the coverage.
   Seven mutations were added:
   - `proof_without_lock_accepted`;
   - `proof_for_locked_value_accepted`;
   - `unlock_round_not_below_current`;
   - `precommit_without_own_prevote`;
   - `precommit_unlock_unchecked`;
   - `receipt_seq_unchecked`, with a new bad receipt set WRONG_SEQUENCE;
   - `advance_while_pending`.

   The remaining guards are listed in section 2.2.1 with the probe. The review also found that the
   policy case of the reuse test changed the generation too. It now changes the policy alone, and
   the combined case is kept as a separate case. Both changes add checks; none weakens one.
6. The contract review of e2aa75d found the first two gaps below; the fix found the third:
   - The monitor checked receipt backing only on the Attest edge, so the stage guard of the slot
     write rested on signer code alone. The ghost now keeps the backed operations, and recording a
     slot for any other operation is UNBACKED (mutation `seal_without_receipts`).
   - Several refusal sites had neither a mutation nor a probe. The quarantine gate looked redundant
     only because no check read it: the new monitor check QUARANTINE_EFFECT now catches
     `quarantine_ignored`, so the gate left the probe. Three more mutations were added
     (`admit_outside_rounds`, `advance_not_later`, `prevote_certificate_unverified`).
   - The stage guard of the journal write was first put in the probe. The probe case ran out of
     memory (over 12 GB), and a two-round search without the guard found REFINEMENT: a second
     PersistIntent after the slot is sealed journals the finished operation again. It now has a
     mutation, `intent_stage_unchecked` (35 in all). Two probe cases at once were killed for lack
     of memory, so the probe now runs its cases one after another.

   Each refusal code now names one site, and `GUARDS` with `test_every_refusal_site_is_classified`
   keeps the inventory complete (section 2.2.1).

   The three-round baseline grew to 976,560 states, because the ghost now carries the backed set.
   All changes add checks; none weakens one.

## 5. What it is not

- **Not the reference and not the target.** It refines a model signer into the core. R1-S.1 to
  R1-S.3 move to Measured for this model only, within bounds; they stay Open for the pinned
  reference and for any Rust signer. R1-S.4 is covered in part: journal first and receipt backing,
  but not the start-up decision `StartExact`. R1-S.5 (closed signing paths) and R1-S.6 (proposals)
  are not covered.
- **Bounded.** One validator, one height, rounds {0, 1} and {0, 1, 2}, values {A, B}.
- **Symbolic witnesses.** Witnesses have no state, anchor, fence or start-up check. Receipt sets
  are chosen by the environment.
- **Shared receipt constants.** The monitor's receipt check is separate code, but it reads the
  same constants as the signer: `DOMAIN`, `GENERATION`, `POLICY`, `ROSTER`, `THRESHOLD` and the
  `Receipt` shape in `receipts.py`. A wrong constant there would mislead both sides.
- **No disk model.** The durable writes are atomic with three outcomes. Partial writes, power loss
  on the signer database (X3) and a resurrected journal are not modelled.
- **No second live copy of the signer** (O6). **No proposals** (R1-S.6).
- **No height advance.**
- **The receipt preimage is a research construction.** The provisioning check is not enforced
  anywhere.
- **No production claim.** Production NO-GO.
