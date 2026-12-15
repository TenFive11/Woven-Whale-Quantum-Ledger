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
| `verification/m4_signer/effect_signer.py` | The concrete signer, a state machine over nine effects: Admit (P0 to P4), PersistIntent (D1), Attest (D2 and D4), PersistAuthorizedSlot (D6), SignAndRelease (D5 and D7), RetransmitExact, AdvanceRound, Crash and Restart. It holds 35 planted mutations. `GUARDS` classifies every refusal site as a mutation, a probe or unreached (section 2.2.1), and the suite checks that inventory against the source and against the refusals the search counts. It imports none of the core's guards |
| `verification/m4_signer/search.py` | Exhaustive breadth-first search, with a monitor that checks every edge |
| `verification/m4_signer/receipts.py` | Symbolic receipt sets for the search. A domain-bound receipt preimage, signed with real Ed25519 |
| `verification/m4_signer/provisioning.py` | The per-(D, W, V, G, P) witness-key inventory check |
| `verification/test_m4_effect_signer.py` | The suite: 27 tests |
| `summary.json` | The recorded search result. The suite compares a fresh run with it |
| `red.out`, `green.out` | The failing-first run (85b5831, before the model existed) and the passing run |
| `redundant_guards.py`, `redundant-guards.out` | The search with each probe-classified guard removed (section 2.2.1) |
| `verification/test_m4_probe_records.py` | 14 tests in under a second, reading only committed files: the section 2.2.1 probe table against `redundant-guards.out`, row by row; each record's required fields, derived counts and classification; the records' monitor and copy hashes against today's files, and the control's refusals against `summary.json`. Negative controls seed each kind of discrepancy |
| `records_red.py`, `records-red.out`, `records-green.out` | Its failing-first run (`records_red.py` applies the checks to the 293d55a records and README and lists every problem) and its passing run |

Run: `python3 -I verification/test_m4_effect_signer.py`, from a temporary directory. It takes
about 5 minutes on 4 CPUs. The model has no `assert`, so `python3 -O` gives the same results; the suite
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
  that last set when its slot is recorded. The ghost also keeps its own quarantine bit: set by a
  durable write whose outcome is not OK, cleared by a crash. The monitor never reads the signer's
  quarantine flag.

The edges from every state are:
- every request (phase, value in {A, B, Nil}, unlock round in {-1} ∪ Rounds);
- the three outcomes of each durable write: OK, UNCERTAIN with the write landed, and UNCERTAIN with
  it lost. Either UNCERTAIN outcome quarantines the process;
- ten receipt sets;
- release;
- every later round;
- a crash from every running state;
- an operator restart;
- a duplicate completion event, when there is a completion to duplicate (the environment's
  enabling condition);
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
| RELEASE_QUARANTINED | a release while the process is quarantined (by the ghost's quarantine bit) |
| QUARANTINE_EFFECT | any other effect of the signer (admit, a durable write, attest, a round change) while the process is quarantined, by the ghost's quarantine bit. A crash ends quarantine, and environment events are not effects of the signer |
| ALPHA | at a quiescent point (up, not quarantined, nothing pending, the core not quarantined), the signer's round, step, lock or highest signed round differs from the core's. The monitor derives the step from the recorded slots with its own lookup. This is an executable fragment of the abstraction function α_S of R1-S.0 |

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

The three-round search meets 25,322,656 refusals under 21 codes; `summary.json` lists the count
for each code, and section 2.2.1 uses them.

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
| `uncertain_intent_as_ok` | JOURNAL_FIRST | JOURNAL_FIRST, QUARANTINE_EFFECT | 3 | 67 |
| `uncertain_seal_as_ok` | RELEASE_UNSEALED | RELEASE_QUARANTINED, RELEASE_UNSEALED | 5 | 854 |
| `unlock_round_below_lock` | REFINEMENT | REFINEMENT | 16 | 74,860 |
| `unlock_round_not_below_current` | REFINEMENT | REFINEMENT | 15 | 58,081 |

Notes:
- `certificate_unverified` and `precommit_without_qc` stop on the same shortest trace, a value
  precommit with no QC. The first also disables the unlock-proof certificate check; that path is
  longer, so a stop at the first REFINEMENT does not show it.
- `unlock_round_below_lock` needs three rounds: a lock at round 1, then an unlock proof from round
  0 at round 2. That is why mutations run with three rounds.

#### 2.2.1 The guard inventory and the guards without a mutation

`effect_signer.GUARDS` names every refusal site; each code occurs at one site only. The search
counts every refusal it meets (`refusals` in `summary.json`). Each site is one of three kinds:
- **Mutation.** One or more planted mutations disable it, and the search detects each one.
- **Probe.** It refuses steps in the unmutated search, yet `redundant_guards.py` deletes it and
  the complete search finds nothing.
- **Unreached.** The complete unmutated three-round search never raises it (Measured), for the
  reason given (Argued).

`test_every_refusal_site_is_classified` checks this inventory against the source, the probe's
case list and the refusal counts: a code is unreached exactly when its count is zero, so every
mutation or probe guard does refuse steps. The receipt checks inside `backed()` are not refusal
sites; each has its own mutation.

The unreached guards:

| Code | Why the search never raises it (Argued) |
|---|---|
| DOWN | the search offers a process that is down only a restart |
| ROUND_NOT_ABOVE_LOCK | a lock is set by a precommit at the current round, whose slot then refuses a different precommit there (EQUIVOCATION; the same one is an exact retransmit); rounds only rise, and a restart puts the round floor above every recorded round |
| PRECOMMIT_UNLOCK_ROUND | an own prevote for the value passed the prevote unlock guard at this round under the same lock, and prevote QCs never disappear |
| PHASE | the search offers only the phases PV and PC |
| ATTEST_NOTHING_PENDING | a journalled stage always has a pending operation |
| SEAL_NOTHING_PENDING | a backed stage always has a pending operation |
| RELEASE_DOWN | the search offers a process that is down only a restart |
| ADVANCE_OUTSIDE_ROUNDS | the search offers only rounds of the configuration |
| CRASH_DOWN | the search offers a crash only to a running process |
| RESTART_UP | the search offers a restart only to a process that is down |
| NO_COMPLETION | the environment duplicates only a completion that happened, of a running process |

`ROUND_NOT_ABOVE_LOCK` rests on guards with mutations (`slot_check_skipped`,
`restart_floor_not_above_max`). PRECOMMIT_UNLOCK_ROUND has no mutation of its own: only
`precommit_unlock_unchecked`, which drops the whole precommit unlock branch, covers it, and that
mutation is detected through the branch's prevote check. The probe case for that prevote check
(below) relies on PRECOMMIT_UNLOCK_ROUND.

##### The probe: surviving mutants, not kills

The probe (Measured: `redundant-guards.out`) works on copies of `effect_signer.py`. It first
searches an unmodified copy (the control), then removes one probe-classified guard at a time and
runs the complete three-round search with the monitor unchanged. The repository's files are not
touched. The runs go one after another, because the largest need most of the memory of a 16 GB
machine. The removed refusal is replaced by a call that records the pass. For each step that
reaches it, the probe counts whether the step then completes (a transition the guard used to
refuse) or a later guard refuses it. Each run writes one JSON record. Its fields are listed in
the probe's docstring; they include the hashes of the modified copy and of the monitor's files,
and `sys.flags.optimize`.

A planted mutation is killed when the search finds its expected violation. A probe case that
finds none is a surviving mutant. Survival can mean genuine redundancy, overlapping enforcement
by a retained guard, restricted reachability within the bounds, or a check that does not look at
what the guard protects. The probe keeps four outcomes apart, and they are never collapsed into
one mutation score:

| Outcome | Meaning | Cases |
|---|---|---|
| Detected mutant | the removal or mutation gives a violation of a named check | the 35 planted mutations; `intent_stage` (REFINEMENT), now the mutation `intent_stage_unchecked` |
| Vacuous | the removed guard is never exercised | ROUND_NOT_ABOVE_LOCK and PRECOMMIT_UNLOCK_ROUND, the probe cases of 333d14a; both are now unreached |
| Behaviourally redundant within the explored configuration | no transition is enabled and no state is added: a later guard refuses every step | PRECOMMIT_UNLOCK_PREVOTE_MISMATCH, NOTHING_TO_RELEASE |
| Invariant-preserving survivor | behaviour changes (new transitions and states) and the ten checks still hold | NIL_WITH_PROOF, PRECOMMIT_WITH_PROOF |

The two vacuous controls of 333d14a are not part of any detection count. They are kept as
evidence of a coverage limit: the probe cases removed guards that the search never reaches.

All runs: rounds {0, 1, 2}, values {A, B}, no mutation, the ten checks of `search.CHECKS`. Generated
states are the initial state plus one per edge, duplicates included.

| Guard removed | Its refusals in the control | Distinct states | Against the control | Generated states | Queue exhausted | Violations | Exit | Time | Steps reaching the removed refusal | Then completed (newly enabled) | Then refused by a later guard | Copy SHA-256 (prefix) | Outcome |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| none (control) | | 976,560 | | 6,179,385 | yes | none | 0 | 107 s | | | | `1177d69f2ca0` | control |
| NIL_WITH_PROOF | 33,024 | 7,531,224 | +6,554,664 | 47,525,757 | yes | none | 0 | 857 s | 124,896 | 124,896 | 0 | `2adff885bb9a` | invariant-preserving survivor |
| PRECOMMIT_WITH_PROOF | 146,448 | 15,788,544 | +14,811,984 | 98,153,217 | yes | none | 0 | 1866 s | 917,568 | 484,992 | 432,576 | `1c84bf28b348` | invariant-preserving survivor |
| PRECOMMIT_UNLOCK_PREVOTE_MISMATCH | 1,952 | 976,560 | +0 | 6,179,385 | yes | none | 0 | 117 s | 1,952 | 0 | 1,952 | `93850d137aa6` | behaviourally redundant within the explored configuration |
| NOTHING_TO_RELEASE | 128,728 | 976,560 | +0 | 6,179,385 | yes | none | 0 | 105 s | 128,728 | 0 | 128,728 | `f5a524a5df69` | behaviourally redundant within the explored configuration |

Every record has `python_optimize` 0 and the same monitor hashes, equal to the repository's
`search.py` (`bba9b14057dd`), `abstract_core.py` (`ee8ce416153b`) and `receipts.py`
(`96d683043e6b`). The control's copy hash equals the repository's `effect_signer.py`, and its
refusal counts equal `summary.json`. A case can reach the removed refusal more often than the
control refuses there, because the removal adds states.

The evidence classes:

| Claim | Classification |
|---|---|
| The four guard-removal searches and the control ran to queue exhaustion | Measured |
| None of the ten monitored checks is violated in them | Measured, within the explored configuration: one validator, one height, rounds {0, 1, 2}, values {A, B} |
| Removing NIL_WITH_PROOF or PRECOMMIT_WITH_PROOF enlarges the reachable states | Measured |
| The ten checks do not cover canonical vote form | Argued, by inspection of the monitor's source |
| For PRECOMMIT_UNLOCK_PREVOTE_MISMATCH and NOTHING_TO_RELEASE, a retained guard refuses every step the removed one refused | Measured: no transition is enabled, no state is added, and the refusal shift is exact |
| Why that retained guard covers it (the reasons below) | Argued |
| The four guards are redundant in general | Not established |
| Removing any of these guards from a runtime is safe | Not established. No runtime protection is removed on this evidence |

All four preserve the ten monitored invariants within the explored configuration. That is weaker
than redundancy, and the README makes no claim of redundancy for the two survivors whose
behaviour changes.

Per guard, the retained mechanisms (Argued unless marked Measured) and what the model does not
show:
- **NIL_WITH_PROOF: a coverage gap in the formal specification.** Removing it adds reachable
  states and enables 124,896 steps the guard refused (Measured): the signer records Nil prevotes
  that carry an unlock round. None of the ten
  checks limits that round. `HonestPrevoteNil` takes none, so REFINEMENT cannot see it, and ALPHA
  does not compare it. SLOT_UNIQUE, ONE_OP_PER_SEQ, RESUME_LOST and UNBACKED compare whole
  operations, the unlock round included, but none limits its value. The only reader in the
  signer is the precommit unlock branch, which requires the own prevote to be the value
  (PRECOMMIT_UNLOCK_PREVOTE_MISMATCH). The guard does constrain the signer; the survival shows
  that the monitor does not establish canonical vote form. In a runtime the unlock round is part
  of the signed bytes that other nodes read, and the model has no such reader.
- **PRECOMMIT_WITH_PROOF: the same gap.** Precommits that carry an unlock round become reachable
  (Measured: of 917,568 steps that reach the removed refusal, 484,992 complete and 432,576 are
  refused by a later guard). No action of the core takes one, and no check limits it.
- **PRECOMMIT_UNLOCK_PREVOTE_MISMATCH.** PRECOMMIT_UNLOCK_ROUND refuses every step the removed
  guard refused (Measured). Why: with two values, an own prevote that is not the value is Nil or
  the locked value. Neither carries an unlock round (NIL_WITH_PROOF, PROOF_FOR_LOCKED_VALUE), so
  the range check fails. This rests on the bound of two values; with a third value it is not
  argued.
- **NOTHING_TO_RELEASE.** NOT_RELEASABLE refuses every step the removed guard refused
  (Measured). Why: with nothing pending the stage is empty, because release, restart and the
  initial state clear both together, so the stage is never SEALED.

Canonical vote form is a separate qualification obligation (see `.claude/state.json`). The ten
checks stay fixed for this campaign, so that every case is compared with the same monitor; no
eleventh check is added to it.

These are statements about the model. Enforcement in an implementation is a separate question:
the guards stay in the signer as defence in depth, and a target implementation must keep them.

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
7. The contract review of 333d14a found that two guards called structural, NOTHING_TO_RELEASE and
   NO_COMPLETION, are raised in nearly every running state, and that nothing checked the
   classification. The search now counts every refusal, and the suite requires a guard to be
   unreached exactly when its count is zero. The counts showed two more errors of mine: the probe
   cases for ROUND_NOT_ABOVE_LOCK and PRECOMMIT_UNLOCK_ROUND removed guards that are never raised,
   so those probe results said nothing. Both are now unreached. Other changes:
   - Guards that mixed an unreached part with a reached one were split: RELEASE_DOWN,
     SEAL_NOTHING_PENDING and ADVANCE_OUTSIDE_ROUNDS are unreached, and NOTHING_TO_RELEASE is a
     probe case (with nothing pending the stage is never SEALED, so NOT_RELEASABLE refuses).
   - A duplicate completion is offered only when there is a completion to duplicate. This is the
     environment's enabling condition, not a signer guard, so it now lives in the search.
   - The monitor keeps its own quarantine bit, from the write outcomes, and derives ALPHA's step
     with its own lookup. It no longer reads the signer's quarantine flag or calls `step_of`.

   The baselines are unchanged (27,504 and 976,560 states). These changes add checks; none
   weakens one.
8. The owner qualified the probe's results (2026-12-07): a case with no violation is a surviving
   mutant, not a kill, and model-level redundancy is not runtime redundancy. The probe now writes
   a JSON record per run, with a control run and the explicit list of checks (`search.CHECKS`,
   tested against the monitor's source), and section 2.2.1 classifies the evidence. The earlier
   runs and what each one first expected stay in the history; their outputs remain at their
   commits:
   - e2aa75d: five cases, each expected and recorded as "redundant". Superseded: the quarantine
     gate was redundant only because no check read it, and the refusal counts added in d3a99a5
     show that the round-not-above-lock and unlock-range checks are never raised.
   - Before 333d14a: `intent_stage` was a sixth case, expected to be redundant. Its run ran out of
     memory, and a two-round search gave a counterexample (REFINEMENT), so it became a mutation
     and never reached a recorded output (history item 6).
   - 333d14a: five cases, each recorded with no violation. Two of them, `round_not_above_lock` and
     `precommit_unlock_range`, removed guards that are never raised, so their results were
     vacuous (history item 7).
   - d3a99a5: four cases, each raised in the unmutated search, none with a violation.
   - This change: the same four cases plus the control, with full records. A container restart
     killed the first run during `precommit_with_proof`; the recorded output is a complete rerun
     (41 minutes, exit 0).

   The corrected interpretation is in claim c171; claims c168 to c170 are not edited.
9. The contract review of 293d55a found two lines that still called a surviving guard "redundant
   within the model" (the GUARDS comment in `effect_signer.py` and the suite's docstring). The
   owner ruled on the same point: all four survivors preserve the monitored invariants within the
   explored configuration, and redundancy is a stronger property. Both lines and the README now
   say so. The probe also counts, per case, the steps that reach the removed refusal and whether
   each then completes, and records the baseline, the state delta, the guard's trigger count, the
   monitor's hashes and the optimisation flag. It classifies each case into one of four kinds,
   kept apart. NIL_WITH_PROOF and PRECOMMIT_WITH_PROOF are recorded as a coverage gap in the
   formal specification (canonical vote form), which is a separate obligation; the ten checks
   were not changed. Claim c172 records the correction; c171 is not edited.
10. The contract review of 12aa7ab (APPROVE) noted that nothing checked the section 2.2.1 table
    against `redundant-guards.out`, or the records' fields, hashes and classification; the
    reviewer compared them by hand. The owner asked for a test (2026-12-15).
    `verification/test_m4_probe_records.py` checks them from the committed files without
    rerunning the probe. Failing first (`records-red.out`): applied to the 293d55a records and
    README, it reports 5 record problems (no `monitor_sha256` or `python_optimize`), 6 repository
    problems (no monitor hashes; the control's copy hash is not today's `effect_signer.py`) and 8
    README problems. On the committed files: 14 of 14 (`records-green.out`). While being written,
    its README check raised `KeyError` on a record without a field instead of reporting it; that
    was fixed before the green run.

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

## 6. Status

The owner accepted M4 on 2026-12-15, for the research model at 12aa7ab: research only, under
RESEARCH_GO / ENGINEERING_GO / PRODUCTION_NO_GO. The branch stays unmerged and on hold; canonical
vote form stays a separate open obligation; no runtime guard is removed. M3 stays the sole
promotion priority.
