# M4-A: architecture preparation for the Rust validator signer (Milestone 4)

Date: 2026-11-30. Track M4-A of the phase 3 contract (`.claude/contract.json`, done_when "M4-A: an
M4 architecture preparation document exists (component inventory, effect order, crash windows,
open decisions); no M4 code").

**Status: preparation only.** This document contains no M4 code and changes no runtime file. It
proposes requirements and lists decisions. It decides nothing. Production is **NO-GO**. O5.1 is on
**HOLD**. L1 is research only. Authority: the owner's ruling "M4 architecture preparation is
authorized", item (10) of "Post-merge reconciliation and owner rulings (2026-11-30)"
(`.claude/state.json:71`).

## 0. Tree, sources and labels

**Tree.** Written on `HEAD` `1d825c7`. `git diff --stat 5a5e89c HEAD` over
`verification/run_p5_multiheight_testnet.py`, `kernel/woven-witness/src`, `kernel/woven-kernel/src`
and `docs/superpowers/specs` is empty, so every runner, kernel and spec line cited below is as merged
in `5a5e89c` (Measured). The runner has 4531 lines and sha256
`7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d` (Measured, `sha256sum`). That is
the pin in `.claude/state.json:53` and `verification/witness_m2/rig.py:32`. In this document,
`:N` with no file name means a line of that runner.

**Sources, in order of authority.**
1. The owner's rulings in `.claude/state.json`:
   - "Phase 3 binding decisions" (`:70`), items (2) M3 and M3-AUTH, (4) Assumption A and (7) R1 to R3;
   - "Post-merge reconciliation and owner rulings (2026-11-30)" (`:71`): items (2) the quarantine
     trigger rule, (3) DG-Q, (4) the shared failure-domain constraint, (6) L1, (10) M4
     preparation GO, O5.1 HOLD and production NO-GO.
2. The known limitations of the pinned reference, `open_risks` (`.claude/state.json:160`),
   items (a) to (c).
3. The design documents:
   - the kernel design `docs/superpowers/specs/2026-11-28-rust-kernel-design.md`;
   - the M2 and M2.1 design `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md`;
   - the O5 design `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`;
   - the O5.1 design `docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md`;
   - `kernel/README.md` and `docs/research/probes/witness-m2/README.md`.
4. The phase 3 interfaces:
   - `docs/research/anchoring/advance-anchor-interface.md`. Its fix wave is in progress (failing
     tests at `2af9b48`), so only its section names are cited;
   - `docs/research/m3/strict-policy.md`;
   - `docs/research/availability/o13-full.md`.
5. A phase 3 scout report and its independent critic informed this document. **They are not in
   the repository.** Every claim taken from them is cited here to the runner or kernel line that
   shows it. A claim that rests only on their uncommitted scratch probes is marked "observed in
   uncommitted scratch, not in the repository" and labelled Argued (by reading).

**Labels.** These are the repository's labels:
- **Measured**: observed by running something; the run is named.
- **Model-checked**: TLC or the simulator, within the named configuration.
- **Argued**: a written argument from the cited code or documents.
- **Specified**: a requirement or interface text that exists in the repository (an owner ruling
  or a specification), not shown to hold anywhere.
- **Open**: not established. **Open (proposed)** marks this document's own proposals: they are
  neither owner text nor decided.

A plain statement of what a cited line of code does is a code reading and carries no label. Every
property carries one label.

## 1. Scope

### 1.1 What M4 is

The repository's milestone text is in the kernel design, §6 "Later milestones":

> **M4. Signer.** Vote and height signing, the journal, `_rpc_all` and the round and decision
> deadlines (change 37). (`2026-11-28-rust-kernel-design.md:362-363`)

This document reads M4 as the validator signer side in Rust. That agrees with the milestone text,
which names the signer's parts. It is set against:
- M2, the witness (`:355-359` of the kernel design);
- M5, the anchored witness (`:364`);
- M6, consensus: proposal and vote acceptance, certificates and epochs (`:365-366`).

This document reads the milestone text to include three things it does not name. Each follows
from the named parts (Argued):

| Included | Why |
|---|---|
| The start-up decision: `_startup_reconstruct` `:2878-3027`, `_restore_pending` `:3029-3074`, `verify_continuity` `:2472-2496`, `_continuity_check` `:2498-2618` | It calls `_rpc_all` and can send the journalled request J to witnesses (`:2554`, `:2597-2608`; docstring `:2535`, `:2550`). It can also seed J into a re-enrolled anchored witness (`:2580`, `:2592`). Leaving it out would leave a producer of witness state for J outside M4 |
| Bootstrap registration: `register_key` `:2432-2470`, called at `:2965-2981` | It is a fence-advancing ADVANCE that the signer sends (change 30) |
| Key custody | The kernel design's risks R6 (sign only through the pinned crate, `:389`) and R13 (keys from the pinned roster, `:391`) bind "the Rust signer" |

Three risks from the kernel design touch M4 directly:
- R6 and R13, above;
- R15, decision C1: a value grammar. "Sign, then halt" is not to be ported (`:398`).

### 1.2 Out of scope

| Item | Status and source |
|---|---|
| O5.1 anchored pending-operation recovery | Designed and modelled, **not implemented**, runtime **HOLD** (`.claude/state.json:48`, `:50`, `:71` item 10). The runner has no `RECOVER` op: its six `RECOVER` hits are `RECOVERY_WAIT_EXACT_TARGET` at `:434, 916, 926, 2542, 2772, 3433` (Measured: `grep -n RECOVER verification/run_p5_multiheight_testnet.py`). M4 carries no O5.1 path (decision 12) |
| L1 (late-lock correction, phase synchronizer) runtime | Research only, runtime HOLD; no timeout-based unlocking and no weakening of signer guards (`.claude/state.json:71` item 6; `:70` item 6) |
| Production | NO-GO (`.claude/state.json:71` item 10; contract constraints) |
| The witness | M2 and M2.1 are done and accepted (`.claude/state.json:72`). The anchored witness and hardware are M5 (kernel design `:364`) |
| Consensus acceptance and the node loop | M6 and M7 (kernel design `:365-368`) |
| O14, validator-authenticated witness ADVANCE | Work package M3-AUTH. Its runtime comes only after a separately reviewed specification (`.claude/state.json:70` item 2) |
| Any M4 code | None is written by this track (contract done_when M4-A) |

## 2. Component inventory

### 2.1 Proposed M4 owner components (names only, no code)

| Component | Holds |
|---|---|
| `sig-evidence` | Verification of proposals, QCs and votes, and of witness receipts. It calls only the M3-07 strict boundary (§6) |
| `sig-rules` | Transition validation: membership, the lock rule, the round fence, the value grammar (decision C1) and the successor-epoch pin |
| `sig-store` | The signer database: schema, journal, record, durability, exclusivity, health and quarantine |
| `sig-client` | The witness client: pinned mTLS client, `_rpc_all`, the exact-receipt count and O6 detection |
| `sig-start` | Start-up: reconstruction, journal restore, the continuity decision, repair, seeding, registration and the retry driver |
| `sig-key` | Key custody and the signing capability (§5) |
| `sig-release` | The only type the network layer accepts: a recorded signed vote |
| `sig-clock` | The round clock, round and decision deadlines, timing bounds and the step clocks |

### 2.2 The pinned reference's validator path

Persistent state is what survives a process restart.

| # | Component | file:line | Responsibility | Persistent state | Trust boundary | M4 owner |
|---|---|---|---|---|---|---|
| 1 | `Ed25519Keyring` | `:800-819` | Derives a seed per id from the public string `sha256("woven-p5-ed25519:<vid>")` (`:802`) and signs with it (`sign_hex` `:809-810`) | None: derived on each start | **None.** The node builds it with every validator id (`:3558`), so every node process holds every seed | `sig-key` |
| 2 | `next_epoch_from_value` | `:1255-1259` | Parses `next_epoch` out of a value | None | A malformed value raises an uncaught `ValueError` from `int()`, not the fail-closed `SignerRejection` at `:3410-3411` (R15) | `sig-rules` |
| 3 | `SignedVote` | `:996-1012` | The signed body (`body_bytes`) | None | The body has **no receipt field**, so a third party verifying a vote cannot see whether witnesses backed it | `sig-rules`, `sig-release` |
| 4 | `parse_witness_reply` | `:2046-2068` (verify `:2063`) | Authenticates a receipt: witness id and Ed25519 under the pinned witness key | None | Legacy verifier (`ed25519_verify_any`); STRICT-1 is not applied here | `sig-evidence` |
| 5 | `rpc_one`, `refused_by` | `:2249-2278` | One exchange, and the per-witness record of the last refusal (O6, change 34) | In memory only | One mTLS connection pinned to that witness's certificate (`:2260-2261` comment) | `sig-client` |
| 6 | `_rpc_all` | `:2280-2347` | All witnesses at once inside one round deadline set **before** the first dispatch (`:2307`); a late reply is discarded | None | Change 37; `WITNESS_ROUND_LIMIT_S` `:2089` | `sig-client`, `sig-clock` |
| 7 | `attest_advance` | `:2408-2430` | Sends ADVANCE. Backed iff at least 3 receipts state exactly `(kid,h,seq,mr,lr,lv,digest)` (`:2411-2414`). Two distinct `conflicting_equal_sequence_advance` refusals raise `DuplicateSignerDetected` (`:2425-2429`) | None | Receipt equality to the exact tuple (changes 23, 24) | `sig-client` |
| 8 | `register_key` | `:2432-2470` | Change 30: seq-0 registration on all four witnesses | `key_registration` row (`:2669-2674`), written at `:2980` | Its QUERY and ADVANCE rounds are not under one window (residual in `.claude/state.json:52`) | `sig-start` |
| 9 | `verify_continuity`, `_continuity_check` | `:2472-2496`, `:2498-2618` | Start-up decision of changes 23, 25, 27, 32, 35 and 36: start on 3 exact holders of J or R; repair one target, J first, only on witnesses that are behind (`:2597-2610`); seed unseeded anchored witnesses (`:2580`, `:2592`); otherwise `ExactTargetWait` (`:2616`) or a final mismatch | None | Writes to witnesses at start-up without a signature. Change 32's `t - 1` holder rule survives as `count(results, x) >= t - 1` (`:2597-2598`; docstring `:399-404`) | `sig-start` |
| 10 | `send_seed`, `seed_unseeded` | `:2367-2405` | Change 36: writes a state into a re-enrolled anchored witness. The witness checks the nonce-bound answers of the others (`verify_seed_answers`, `:1804`) | None at the signer | Candidates are `targets`, which include J (`:2580`) | `sig-start` |
| 11 | `probe_round_clock`, `check_timing_bounds` | `:2102-2128`, `:2131-2143` | Round clock (`CLOCK_BOOTTIME` if usable, else `time.monotonic`); the bound `limit·(1+ε) < quiet·(1-ε)` | None | Fail-closed without BOOTTIME only for a set with an anchored endpoint (`:2197-2204`) | `sig-clock` |
| 12 | `SIGNER_SCHEMA` | `:2625-2675` | Tables `signed_slots` (`UNIQUE(domain, epoch, height, round_num, kind)`, `:2634`), `lock_history`, `height_commits`, `precommit_intents`, `pending_requests`, `key_registration`; append-only triggers (`:2665-2668`, `:2673-2674`) | The whole signer state | `journal_mode=DELETE` is read back at open (`:2760-2761`). `synchronous=FULL` is set (`:2627`) but not read back (critic §2). No directory sync after the journal unlink (as for the reference witness, `.claude/state.json:147`) | `sig-store` |
| 13 | `PendingAttempt` | `:2678-2692` | The one pending request, with a `finish` closure that signs and records | Mirrors the `pending_requests` row | **Open risk (c):** `finish` is a public closure. Calling it after a receipt shortfall signs and records a PREVOTE with zero attestation calls (`.claude/state.json:160`) | replaced by `sig-key` tokens (§5) |
| 14 | Exclusivity | `:2737-2756` | `flock` on `<db>.lock` and on the database file (change 22) | Lock files | One host only. Copies on two hosts rely on the witnesses (O6) | `sig-store` |
| 15 | Step clocks | `:2798-2833` | `start_step_clock`, `_verify_timeout`. `TimeoutEvidence.observed_mono_s` is ignored and the signer's clock decides | In memory | The node reads the private `signer._step_started` (`:3989`) and `signer._conn` (`:3705`). Same process | `sig-clock` |
| 16 | Evidence checks | `verify_qc_for_roster` `:2835-2852`, `verify_proposal` `:2854-2873` | Ed25519 and roster checks on QCs and proposals | None | Legacy verifier; STRICT-1 not applied | `sig-evidence` |
| 17 | Quarantine | `_quarantine` `:2875-2876`; checked at `:3077`, `:3405` | Sets `LOCKED_UNKNOWN` and `quarantined` | **In memory only.** `:3025` clears it on every successful start | Not durable, no marker | `sig-store` |
| 18 | `_startup_reconstruct` | `:2878-3027` | Rebuilds lock and round from `signed_slots`; quarantines on an inconsistent history; sets `min_new_signing_round = local_max_r + 1` (`:3024`) | Reads all tables | The journal row is validated before use (`:2994-2999`) | `sig-start` |
| 19 | `_restore_pending` | `:3029-3074` | Accepts the journal row only if it fits the slots: digest equals `vote_digest(body)`, numbers equal the slot state, certificates are re-verified | Reads `pending_requests` | A row that does not fit quarantines (`:2997-2999`) | `sig-start` |
| 20 | Gates | `_ensure_active_member` `:3076-3081`, `_refuse_while_pending` `:3083-3086` | Quarantine, one pending request (change 17), roster membership | None | Every signing entry calls them | `sig-rules`, `sig-store` |
| 21 | `settle_pending` | `:3094-3103` | Repeats the pending request unchanged, then `_record` | None | – | `sig-start`, `sig-client` |
| 22 | `_retransmit_or_fence` | `:3112-3124` | Returns a stored signature for the same slot and value; refuses a conflicting one; refuses a new vote below the post-crash fence or the current round (change 21) | Reads `signed_slots` | Re-releases without witness contact (P3 in §3.1) | `sig-rules`, `sig-release` |
| 23 | Signing entries | `:3141`, `:3152`, `:3189`, `:3197`, `:3226` | `sign_prevote_value`, `sign_prevote_nil_rejected`, `sign_prevote_nil`, `sign_precommit_and_lock`, `sign_precommit_nil` | – | **No caller authentication**: any in-process code may call them | `sig-rules` (entry) |
| 24 | `_two_phase_vote` | `:3236-3262` | Body bytes and next seq (`:3240-3246`, read outside the journal transaction), journal, attest, record | – | – | `sig-rules` → `sig-store` → `sig-client` → `sig-key` |
| 25 | `_journal` | `:3264-3287` | One transaction: intent row plus `pending_requests` row (`:3271-3282`) | `precommit_intents`, `pending_requests` | – | `sig-store` |
| 26 | `_finish_vote` | `:3295-3331` | Sign (`:3303`), then one transaction: slot, lock, intent resolved, journal row deleted (`:3305-3322`) | `signed_slots`, `lock_history` | Receipts are not stored (`:2628-2635` has no receipt column) | `sig-key`, `sig-store` |
| 27 | `_finish_height` | `:3333-3360` | The height record; no signature | `height_commits` | – | `sig-store` |
| 28 | `_attest` | `:3362-3393` | Sets `_pending` (`:3379`), calls `attest_advance`, sets the O6 halt (`:3385-3393`) | `duplicate_detected` in memory (`:2777`, `:3391`) | Docstring `:3375-3378` is stale: change 35 can send J at start-up (`:2535`, `:2550`, `:2554`) | `sig-client` |
| 29 | `_record` | `:3395-3401` | `attempt.finish()` (`:3399`), then clears `_pending` (`:3400`) | – | The only call path to `finish`, by control flow | `sig-key` |
| 30 | `advance_height` | `:3403-3423` | Commit-QC check, successor-epoch pin (`:3409-3411`), journal, attest, record | `height_commits` | – | `sig-rules`, `sig-store` |
| 31 | `open_signer_when_witnesses_answer` | `:3426-3447` | Reopens while start-up is undecided, until `give_up_at` | None | – | `sig-start` |
| 32 | Node: construction, proposals, adversary, halt, release | `:3558`; proposal signing `:3831`; Byzantine branch `:3820`; `DUPLICATE_SIGNER_HALT` exit 4 `:3798-3806`; broadcast e.g. `:4012-4013`; start round `:3757` | – | – | Proposals are signed with the keyring, with no journal and no witness | node (M6/M7); proposals are decision 6 |

**Witness-side partners** (not M4; they define what a receipt means):
- `witness_store_advance` `:1360-1396`;
- the anchored write path `_anchored_write_new` `:1683-1708`: intent commit `:1687-1691`, then `anchor.advance` `:1697`, then row commit `:1701-1704`, and only then a receipt;
- `sign_witness_receipt` `:1744-1773`;
- `QuietPeriod` `:1588-1612`.

**Not M4 references:**
- `MandatoryDurableSigner` in `verification/run_p3_p4_gate_suite.py:386`. It signs at `:742`
  before `BEGIN IMMEDIATE` at `:754`;
- the keyrings of `run_p3_p4_repaired_suite.py` and `run_p3_p4_rev3_suite.py`.

They still run in CI (`.github/workflows/check.yml:34-41`). The oracle is the pinned runner only
(`.claude/state.json:53`).

### 2.3 The Rust kernel

The kernel has no Rust signer, journal, witness client, round deadline, `CLOCK_BOOTTIME` use or
start-up decision. **Measured** at `HEAD` with `grep -rn 'verify_strict\|fn verify\|ClientConfig\|CLOCK_BOOTTIME\|Instant::now' kernel --include=*.rs` (excluding `kernel/target`):
- `tls.rs` has `server_config` (`:129`) and `accept` (`:238`), and no client configuration;
- there is no `verify` function in `kernel/**/*.rs`;
- `Instant` is the only clock (`tls.rs:194`, `:243`).

| Component | file:line | Responsibility | Persistent state | Trust boundary | M4 owner |
|---|---|---|---|---|---|
| `crypto::sign`, `public_key` | `kernel/woven-kernel/src/crypto.rs:1-11` | Ed25519 through `ed25519-dalek`; `sign(seed, msg)` takes the raw seed | None | Any caller holding a seed can sign. No capability | wrapped by `sig-key` |
| `canonical.rs`, `pyjson.rs`, `keyid.rs` | `kernel/woven-kernel/src/` (`kernel/README.md:20-29`) | Reference-exact JSON writers and reader, key-id rule | None | Parity on the M1 vectors only (`kernel/README.md:22-24`) | reused by `sig-rules`, `sig-client` |
| `witness::handler::receipt` | `kernel/woven-kernel/src/witness/handler.rs:165-179` | Builds and signs a witness receipt (`sign(&cfg.seed, …)` `:179`) | None | `pub fn`, callable without a permit; the tests do so (`kernel/woven-witness/tests/server.rs:342`) | witness, not M4 |
| `Health`, `Reason` | `kernel/woven-witness/src/store.rs:130-168` | `Healthy` or `Quarantined(Reason)`, with no way out within the process | Marker `<db>.quarantined` (`:485-519`) | Mutex-guarded (`Guarded`, `:360-364`) | precedent for `sig-store` |
| `SigningPermit` | `store.rs:266-302` | Exists only if `Healthy` at creation (`authorize` `:625-627`); holds the mutex guard; `sign` runs a closure under it (`:297-301`) | None | Holds **neither the key nor the signing function** (`:282-285`, `:297-301`). Drop-before-Emit is "not enforced by the type" (`:274-279`) | precedent for `sig-key` |
| `PendingCommit::commit` | `store.rs:306-345` | B4, `COMMIT`, directory-sync barrier, then AuthorizeReceipt; a `COMMIT` error or failed barrier quarantines | The watermark row | `guard:sqlite_commit` `:325`, `guard:durability_barrier` `:355` | precedent for `sig-store` |
| Durability settings | `store.rs:66`, `:552` | `synchronous=EXTRA`, read back as 3, or quarantine (`Readback`) | – | Owner ruling of 2026-11-29 (`.claude/state.json:61`) | precedent for `sig-store` |
| Server sequence | `kernel/woven-witness/src/server.rs:154-186`, `sign_receipt` `:192-195`, `sign_query` `:198-201`, `signed` `:207-210` | CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit; the permit is consumed before `send_all` | – | Pinned mTLS (`guard:pin` `:157`) | precedent for `sig-client` (the other end) |
| Crash-cut barriers | `kernel/woven-witness/src/barrier.rs:1-68` | Test-feature pause points B0–B7, BR, BQ, BS; compiled out of release builds | – | – | precedent for M4 crash cuts |
| Planted-fault runner | `kernel/mutants/run_witness_faults.py:90-195` (17 `Fault(` entries) | Marker-line patches, each with an intended test | – | Includes `signed_outside_permit`, `replay_signed_outside_permit` and `query_signed_outside_permit` (`:173-190`) | precedent for M4 faults |
| Unsafe policy | `#![forbid(unsafe_code)]` at `kernel/woven-kernel/src/lib.rs:1`, `kernel/woven-witness/src/lib.rs:1`, `main.rs:1` | First-party safe Rust; dependencies include `unsafe` Rust and C (`kernel/README.md:120-148`) | – | The witness is **not** memory-safe by construction (`kernel/README.md:122-124`) | carried to M4 |

## 3. Effect order for one signing decision

### 3.1 A vote

Steps P0 to P4 have no durable effect. D1 to D7 are the effects. "Durable" means it survives a
SIGKILL of the signer process. Power loss is §4, row X3.

| # | Effect | Durable where | Reference file:line | Invariant the position protects |
|---|---|---|---|---|
| P0 | In-process call by the node | – | `:3141`, `:3152`, `:3189`, `:3197`, `:3226` | – |
| P1 | Gate: quarantine, one pending request, roster | – | `:3076-3086` | **I2 OnePending** (change 17) |
| P2 | Evidence and transition: proposal, QC, lock rule, signer-clock timeout | – | `:2835-2873`, `:3126-3139`, `:2824-2833` | Lock safety (outside this document) |
| P3 | Slot lookup: retransmit, equivocation refusal, post-crash and round fence | – | `:3112-3124` | **I5 SlotUnique**; **I7 PostCrashFence** |
| P4 | Body bytes and next seq | – | `:3240-3246` | – |
| **D1** | **Journal**: `BEGIN IMMEDIATE`; intent row; `pending_requests` row with the full payload; `COMMIT` | signer DB | `_journal` `:3271-3282` | **I1 JournalFirst**: no witness sees a request that the signer cannot resume unchanged (maths §5.4, `docs/research/woven-maths-current.md:259-262`) |
| **D2** | **Witness requests**: ADVANCE with the exact tuple to all four, inside one round deadline | each witness's DB | `_attest` `:3379-3384` → `attest_advance` `:2416-2418` → `_rpc_all` `:2280-2347`, deadline `:2307` | **I3 ExactBinding** (changes 23, 24): a receipt counts only for the exact tuple. **I10 OneOpPerSeq** (maths §5.3, `:253-257`). **I9 RoundDeadline** (change 37) |
| **D3** | **Anchor advance** (Assumption A), at each **anchored** witness, before its receipt | the witness's anchor | Reference: `_anchored_write_new` `:1683-1708`, `anchor.advance` at `:1697`, before the row commit and the receipt. Rust M2.1: unanchored, no D3 (`kernel/README.md:14-16`). Target: AdvanceAnchor §4 "Outcomes and the caller's obligations" (Committed → row commit and barrier → AuthorizeReceipt → Sign → Emit) | **NeverForgets** at the witness; no receipt precedes its anchor. Under AdvanceAnchor, `Uncertain` and `Unavailable` give no receipt from that witness |
| **D4** | **Receipts**: at least 3 from distinct pinned witnesses, each verified and each stating the exact tuple | **nowhere** at the signer: receipts are not stored (`:2628-2635`) | verify `:2063`; `backed` `:2413-2414`; shortfall `:2430` | **I4 SignedBacked** (`formal/witness_fence/WitnessFence.tla:299`) |
| **D5** | **Sign**: Ed25519 over the journalled body bytes | memory only | `_finish_vote` `:3302-3303`, reached through `_record` `:3399` | **I8 SignOnlyAuthorized**: enforced by control flow only (open risk (c), `.claude/state.json:160`) |
| **D6** | **Record**: `BEGIN IMMEDIATE`; `signed_slots` (and `lock_history`); intent resolved; journal row deleted; `COMMIT` | signer DB | `:3305-3322` | **I5 SlotUnique** (`UNIQUE` `:2634`, append-only `:2665-2668`); **I7 PostCrashFence** (`:3024`); journal and record exchange atomically |
| D6' | In-memory state: `r_max_signed`, lock; `_pending` cleared | memory | `:3328-3330`, `:3400` | I2 is released only after D6 |
| **D7** | **Reply**: the signed vote is returned; the node broadcasts it | network | return `:3331`; node e.g. `:4012-4013` | **I6 ReleaseAfterRecord**: Release ⇒ Authorized ∧ Durable(record) |

Labels:
- The order D1 → D2 → D4 → D5 → D6 → D7 for a vote is **Argued (by reading `:3236-3331`)**:
  `_two_phase_vote` journals, attests and records in that order, and `_finish_vote` signs at
  `:3303` before its one transaction `:3305-3322`. It was also observed in uncommitted scratch, not
  in the repository. The committed crash driver supports D4 before D5 only: its sign hook logs
  whether the witnesses hold the digest at each signature (`docs/research/probes/fence-limits/crash_driver.py:92-95`),
  and the matrix checks that a signature exists only once three witness databases hold it.
- D3 is not observed at the signer. Its position is a code reading of the witness (`:1683-1708`).
- I1, I3, I10 OneOpPerSeq and I6 are **Argued** (maths §5.3, §5.4) and tested (§4).
- SignedBacked and NoConflict are **Model-checked** on the abstract fence model
  (`formal/witness_fence/README.md:69`, `x1_f1_liar`, 2,614,182 states, complete,
  `results/x1_f1_liar.out`). That model abstracts the signer (`WitnessFence.tla:10-26`).
- I8 is **Argued** on the only call path. It is broken by an in-process call to `finish`
  (`.claude/state.json:160` item (c), which records it as Measured in scratch: **Measured in
  uncommitted scratch; not reproducible from the repository**). The reading that supports it:
  `finish` is a public field of the dataclass (`:2678-2692`) and its closure signs without any
  check (`:3289-3293`, `:3303`).

### 3.2 A height advance

1. Gates (`:3405-3407`).
2. Commit QC (`:3408`).
3. Successor-epoch pin (`:3409-3411`).
4. D1 (`:3419-3421`).
5. D2 to D4 (`:3422`).
6. D6 in `_finish_height` (`:3336-3346`).

There is **no D5**: a height advance is witness-authorized durable state with no signature
(code reading: `_finish_height` `:3333-3360` calls no signing function).

### 3.3 Other producers of witness state for this key

| Producer | When | What it sends | Lines | Passes through D1? |
|---|---|---|---|---|
| Start-up repair | `verify_continuity`, at most one target, **J first** | ADVANCE for `chosen`, which can be J (not yet backed), only to witnesses behind it | `:2597-2610`; docstring `:2535`, `:2550` | Yes: J is already journalled. It is not D5: nothing is signed or released until `settle_pending` |
| Anchored seeding (change 36) | `verify_continuity`, anchored sets | SEED of a candidate in `targets` (J or R) to an unseeded witness | `:2580`, `:2592`, `send_seed` `:2367-2405` | J is journalled; R is recorded |
| Registration (change 30) | First start of an empty DB | The fixed seq-0 tuple | `:2432-2470`, `:2965-2981` | No journal; `key_registration` is written after all four hold it (`:2980`) |

**Proposed requirement for M4 (Open (proposed)):** every write to a witness for this key carries a tuple drawn
from exactly one of three sources:
- the restored journal row;
- the recorded history;
- the fixed registration tuple.

This is today's behaviour (code reading). This document proposes making it a type property (§5, decision 15).

### 3.4 Where the order is enforced in the reference

| Property | How | Kind |
|---|---|---|
| D1 before D2 | `_journal` returns the `PendingAttempt` that `_attest` takes (`:3256-3259`, `:3419-3422`) | The only code path in the class (Argued) |
| I2 OnePending | `_refuse_while_pending` `:3083-3086`, called from every entry | Enforced in the class (Argued) |
| D4 before D5 | `_attest` raises unless backed (`:2419-2430`); `finish` reached through `_record` | **Conventional.** Bypassed by a direct `finish()` call (Measured in uncommitted scratch; not reproducible from the repository; recorded in `.claude/state.json:160` (c); reading: `:2678-2692`) |
| D6 before D7 | The signed vote is a value created after `COMMIT` (`:3322-3331`) | Data flow in one process (Argued) |
| Signer-owned timeouts | `_step_started` written only by `start_step_clock` (`:2813`) | Conventional: the node reads private fields (`:3989`, `:3705`). Change 29 calls this "an API boundary, not a process boundary" (`:354`) |
| Key use | `Ed25519Keyring(all_vids)` (`:3558`) | **None** |

## 4. Crash windows

Stop-point names are those of the crash matrix:
- the points: `docs/research/probes/fence-limits/crash_matrix.py:77-100`;
- the SQL triggers: `crash_driver.py:129-155`;
- the `wit` points: `crash_driver.py:175-185`. There the client delivers to the listed witnesses
  one after the other, then SIGKILLs itself before it evaluates any receipt.

The matrix checks, after every life:
- the signer resumes a journalled request unchanged;
- the recorded vote has the journalled bytes;
- a signature exists only once three witness databases hold the request's digest.

These checks are listed in `docs/research/probes/fence-limits/README.md` under `crash_matrix.py`.
Recorded results:
- `crash_matrix.registration.out`: `SUMMARY: 826 cases, 0 with anomalies, 0 waited for a fourth
  witness` (Measured, recorded log; not re-run here);
- `crash_matrix.after.out`: 826 cases, 0 anomalies, 3 waited.

### 4.1 Gaps between consecutive effects (a vote; heights in X5)

| Gap | A crash leaves | Recovery must | Covered by | Not covered |
|---|---|---|---|---|
| **G0** before D1 | Nothing durable; no witness asked | Normal start. A later request at that seq may differ; no witness saw the first | Crash matrix `pre_journal` | – |
| **G1** inside D1 | SQLite rolls back the transaction | As G0 | Crash matrix `mid_journal_a`, `mid_journal_b` | Power loss inside D1 (X3) |
| **G2** D1 → D2 | One unresolved intent and its journal row; no witness holds J | `_restore_pending` validates the row (`:3029-3074`); `verify_continuity` with J as a target; `settle_pending` repeats J unchanged | Crash matrix `post_journal`; `test_a_vote_is_resumed_wherever_the_process_stopped` (`verification/test_p5_liveness.py:1232`) | – |
| **G3** during D2/D3: k of 4 witnesses hold J (k = 1..4) | As G2; k witnesses hold J. Anchored witnesses can be anywhere in their own K/F cuts (X6) | As G2. A holder sees a replay. Change 35: start on 3 exact holders; repair J at most once on witnesses behind; else `ExactTargetWait` (liveness) or a final mismatch (quarantine) | Crash matrix `wit0`, `wit3`, `wit01`, `wit012`, `wit0123`; `test_validators_killed_during_a_witness_outage_resume_their_request` (`verification/test_p5_hidden_lock.py:890`); `fence_search.py`: 5,300 schedules in three runs, 0 violations (Measured, recorded in `docs/research/probes/fence-limits/fence_search.after.out`; summary in that directory's `README.md`); TLA+ fence: crash and restart of either copy, late or lost messages (Model-checked, one faulty witness, complete) | The model takes the start-up check and its repair as one atomic step in which every witness answers (`formal/witness_fence/README.md`, "What the model is not"). Interleavings of a repair with concurrent writes are tested, not modelled |
| **G4** D4 → D5: receipts in hand, nothing signed | Durable state identical to `wit0123` or `wit012`: the witnesses hold J, the signer holds the journal row | As G3. The start-up check starts on 3 exact holders of J; `settle_pending` gets replays and signs | Crash matrix `wit012` and `wit0123` (the kill falls after delivery and before evaluation: the same durable state) | – |
| **G5** D5 → D6: signed in memory, not recorded | Nothing durable beyond G4. The signature was never released | As G4. Re-signing the journalled bytes gives the same signature (RFC 8032 is deterministic: **Argued**; equal signature prefixes were observed in uncommitted scratch, by raising and **not** by SIGKILL, not in the repository) | **None by SIGKILL**: the matrix has no point between `sign_hex` and `BEGIN IMMEDIATE` (`crash_matrix.py:77-100`) | **Open**: a SIGKILL cut at this gap |
| **G6** inside D6 | Rolled back; the journal row is back | As G4, with the same signature | Crash matrix `mid_record_a`, `mid_record_b`, `mid_record_a_3wit` | Power loss inside D6 (X3) |
| **G7** D6 → D7: recorded, not replied | Slot recorded, journal row gone; three witnesses hold J, now R | Normal start on R at round `local_max_r + 1` (`:3024`, `:3757`). The recorded vote of that round may never be broadcast. Liveness only (Argued) | Crash matrix `post_record`, `post_record_3wit` (killed after the record `COMMIT` returns, `crash_driver.py:153-154`) | – |
| **G8** after D7 | Normal | – | – | – |

### 4.2 Windows that are not a gap between two effects

| Window | A crash or fault leaves | Recovery must | Covered by | Not covered |
|---|---|---|---|---|
| **X1** start-up check | Nothing signed | Undecided → `continuity_undecided`, retry (`:3426-3447`); the 4.0 s window expiring is undecided (`:2097`, `:2494-2495`) | `StartupContinuityTest` (`verification/test_p5_liveness.py:1537`); crash matrix second-life points (`crash_matrix.py:94-100`) | Interleavings, as G3 |
| **X2** registration | Key not recorded in `key_registration` | Re-registration is answered as a replay (`:2432-2470`) | `verification/test_p5_registration.py`; `crash_matrix.registration.out` | QUERY and ADVANCE not in one window: accepted as safe in `.claude/state.json:52`. M4 must re-decide it (decision 11) |
| **X3** power loss on the **signer** database | `DELETE` plus `FULL`, with no directory sync after the journal unlink (`:2626-2627`). A resurrected hot journal could roll back D6 after D7 has released the signature. The rolled-back signer then holds the state of a stale copy | Unknown. If the rollback is detected, the start-up check meets witnesses ahead of it (mismatch, then quarantine). If one witness also forgot, this is the stale-copy case: covered only with \|B_eff\| ≤ 1 (§8) | **None.** No analysis was found for the signer database (Measured: `grep -rn -i 'hot journal\|directory sync\|synchronous' docs formal kernel/README.md .claude/state.json`, filtered to lines that also say `signer`, outside this file, gives one line, the owner's quarantine trigger rule, `.claude/state.json:71` item 2, which is not a power-loss analysis). Not found by grep is weaker than shown absent | **Open.** The witness analogue is a registered critical risk (`.claude/state.json:147`) |
| **X4** O6 halt | `duplicate_detected` in memory only (`:2777`, `:3391`); exit code 4 (`:3798-3806`) | The restarted copy is quarantined by its start-up check (`:3385-3390` comment) | `test_a_restarted_halted_copy_is_quarantined` (`verification/test_p5_duplicate_signer.py:98`) | A durable halt (decision 10) |
| **X5** height advance at any point above | As for votes, with no D5 | As for votes. The commit QC returns to `commit_certs` from `committed_chain` (`:3720-3722`, `:3906-3911`) | Crash matrix operations `height_advance*`, `first_vote_of_new_*` (`crash_matrix.py:69-74`); `docs/research/probes/fence-limits/cluster_crash_at_commit.after.out` | – |
| **X6** inside one anchored witness's D3 | AdvanceAnchor §6 "The crash-cut model": K0–K4 and F1–F5 | `Uncertain` quarantines that witness (absorbing). `Unavailable` gives no receipt. A restart begins with `ReadAnchor` | AdvanceAnchor simulator: `CrashCutTest` (`verification/test_anchor_sim.py:217`). **Model-checked within bounds (simulator); fix wave in progress, see `docs/research/anchoring/advance-anchor-interface.md`** | The reference's anchored path keeps limitation (a): an EIO on the anchor directory fsync still signs (`.claude/state.json:160` (a)). Hardware: OD-14 and M5 |
| **X7** inside one unanchored Rust witness's commit | M2.1 crash-cut matrix C1–C11, C3.n, C5.n and the S-series (spec §7, `2026-11-29-rust-witness-m2-design.md:463-540`) | Previous or new state, never mixed; quarantine on a failed barrier or `COMMIT` | `verification/test_witness_m2_crash.py`. R_crash **Measured** (`docs/research/probes/witness-m2/README.md:176-218`) | R_power is **Open**: "not measured here" (same README); physical power-loss qualification is a deployment gate |
| **X8** O5.1 shapes | `R, R, J, silent` makes the signer wait under change 35 | Wait; O5.1 recovery is HOLD | `docs/research/probes/recovery-o5-1/README.md`: 42 waits; recovery only on the oracle | Not an M4 path |

### 4.3 Summary of coverage

- **Covered by SIGKILL on the reference** (Measured, recorded logs): G0, G1, G2, G3, G4, G6, G7, X5.
- **Model-checked** (abstract fence, one faulty witness, complete): crash and restart of signer
  copies as abstract steps, and the safety of the start-up rule as one atomic step.
- **Model-checked within bounds (simulator); fix wave in progress**, see `docs/research/anchoring/advance-anchor-interface.md`: X6.
- **Measured on the Rust witness:** X7, R_crash only.
- **No coverage:**
  - G5 by SIGKILL;
  - X3, power loss on the signer database;
  - every window on a **Rust** signer, since none exists;
  - start-up repair or seeding interleaved with concurrent writes, which is tested but not
    modelled.

**Proposal (Open (proposed)):** M4 would get its own crash-cut matrix with barrier points at every gap
G0 to G7 and at X1 and X2. It would copy the M2.1 mechanism (`barrier.rs`, `cuts.py`) and keeps the
reference matrix's per-life checks.

## 5. Capability boundary for signing (a requirement, not code)

**Problem.** In the reference, D4 → D5 is control flow. `PendingAttempt.finish` is a public closure
(`:2678-2692`), so in-process code can sign without receipts (open risk (c),
`.claude/state.json:160`). Every node process also holds every seed (`:3558`, `:802`). The owner's
ruling R3-CORE asks for "signer refinement imply honest signing history, over every signing path"
(`.claude/state.json:70` item 7). That needs the set of signing paths to be closed.

**Precedent.** M2.1's `SigningPermit`:
- exists only if the store was `Healthy` at creation (`store.rs:625-627`);
- holds the mutex guard (`store.rs:282-285`);
- is `#[must_use]`;
- is consumed before Emit by the server's structure (`server.rs:192-201`).

But it holds **neither the key nor the signing function**:
- `sign` runs any closure (`store.rs:297-301`);
- the receipt is signed by a public function that takes the seed (`handler.rs:165-179`);
- the tests call that function without a permit (`tests/server.rs:342`);
- the drop-before-Emit rule is "not enforced by the type" (`store.rs:274-279`).

So "every signature under a permit" holds by:
- the server's structure;
- a lexical test (`test_no_send_while_a_permit_is_live`, `kernel/mutants/test_run_witness_faults.py:287`);
- pinned markers (`durability_markers_are_unique_and_pinned`, `kernel/woven-witness/tests/store.rs:778`);
- planted faults (`kernel/mutants/run_witness_faults.py:173-190`).

Q-NOSIGN carries the label `Proved at S_Q` for the abstract store and is **Argued** at the code
(`docs/research/refinement/r1c-quarantined-store.md:92`). The residual race limit is in
`.claude/state.json:154`.

**Proposed requirements for M4 (all Open (proposed); none is owner text or decided):**

1. **CAP-1, key confinement.** The validator seed exists only inside `sig-key`. No function
   outside `sig-key` takes or returns a seed or a signing key. `woven_kernel::crypto::sign`
   (`crypto.rs:9-11`) is reachable only from `sig-key`. Each process holds only its own
   validator's key, derived from or bound to the pinned roster (R13). It is never derived from a
   public string.
2. **CAP-2, token-only signing.** The one signing entry of `sig-key` takes a `SignPermit` by value
   (consumed, not `Clone` or `Copy`, private constructor). It signs exactly the body bytes the
   permit carries. No signing function accepts caller-supplied bytes.
3. **CAP-3, construction.** A `SignPermit` can be built only from two parts that bind the same
   `(kid, h, seq, mr, lr, lv, digest)`, where `digest` is the digest of the carried body bytes:
   - a `JournalledIntent`, returned only by the D1 commit or by the start-up validator equivalent
     to `_restore_pending`;
   - a `WitnessAuthorization`, built only by `sig-client` from at least 3 receipts from distinct
     pinned witnesses, each verified through the M3-07 boundary and each stating exactly that
     tuple within one `RoundDeadline`.
4. **CAP-4, health.** The permit is created under the signer store's lock while `Healthy`, as in
   `authorize` (`store.rs:625-627`). Quarantine follows the owner's trigger rule: StorageUncertain
   ⟹ Quarantine; Quarantine ⟹ no new evidence authorization; irreversible for the process
   (`.claude/state.json:71` item 2).
5. **CAP-5, one at a time.** At most one `JournalledIntent` is live. This is the type form of
   `_refuse_while_pending` (`:3083-3086`).
6. **CAP-6, release.** The network layer accepts only a `ReleasableVote`. One is produced by D6
   (or by D5 under order (B), decision 1). A retransmit produces one from a recorded slot (P3).
7. **CAP-7, start-up writes.** Repair and seeding produce a `WitnessWrite` only from a restored
   `JournalledIntent`, from the recorded history or from the registration tuple (§3.3). They never
   produce a `SignPermit`.
8. **CAP-8, no-bypass checks.** The type argument is backed by mechanical checks:
   - a test that `ed25519_dalek::SigningKey` and `crypto::sign` are named only inside `sig-key`;
   - unique `guard:` markers on D1, D4, D5, D6 and D7, pinned by a test;
   - planted faults: sign without receipts, sign on 2 receipts, sign on a receipt for another
     digest, release before record, sign while quarantined, and a second pending intent. Each must
     be caught at its intended test;
   - `#![forbid(unsafe_code)]` as today.

   This mirrors M3-07's "mechanical no-bypass check and planted faults" (contract done_when M3-07).

**Limits (Argued):** Rust privacy and type-state bound code paths within one crate graph. They do
not stop:
- a process that can read the key file from signing outside the protocol;
- `unsafe` code in a dependency (`kernel/README.md:122-124`).

Key custody is therefore a deployment requirement too (§8, hardware custody; decision 5). A
signed vote carries no receipt (`:996-1012`), so verifiers elsewhere cannot tell a fenced
signature from an unfenced one. The fence is an honest-signer discipline, not a cryptographic
gate (Argued).

## 6. Interfaces M4 depends on

| Interface | Status | Source | What M4 needs from it |
|---|---|---|---|
| **M3-07** strict verification boundary (WOVEN-ED25519-STRICT-1) | **Not built.** The policy, model and corpus exist; the Rust boundary does not | `docs/research/m3/strict-policy.md:3-5`; §12 "Honest labels" (the production-backend row is Open); no `verify` in `kernel/` (Measured, grep) | `sig-evidence`: every proposal, QC, vote and receipt check (`:2835-2873`, `:2063`) goes through it. Legacy-accepted, strict-rejected inputs are intentional divergences (`.claude/state.json:70` item 2) |
| **AdvanceAnchor** (Assumption A) | **Specified and simulated; OD-14 open**; fix wave in progress | `docs/research/anchoring/advance-anchor-interface.md`: §1 "Scope", §4 "Outcomes and the caller's obligations", §6 "The crash-cut model", §9 "Safety properties and the simulator", §11 "REQ's OD-1 to OD-14 against the interface"; ruling `.claude/state.json:70` item 4 | Inside the witness, not the signer. M4 relies on its outcome semantics: a witness with `Uncertain` or `Unavailable` gives no receipt. Whether the **signer** database needs its own anchor is decision 18 |
| **DG-Q** | **Specified, not deployment-verified**; mandatory and non-waivable | `.claude/state.json:71` item 3; `:150`; `:158` | If the signer's quarantine becomes durable (decision 4), the signer needs the same deployment gate. A marker on the faulted storage cannot satisfy it |
| **M3-AUTH / O14** (validator-authenticated witness ADVANCE) | **Design pending.** No design document found (grep: `M3-AUTH` appears only in `strict-policy.md:58`, `:341`) | `.claude/state.json:70` item 2; maths O14 row (`docs/research/woven-maths-current.md:1581`: requests authenticated by TLS pin only) | If requests are signed with the validator key, `sig-key` gains a second message kind. That needs domain separation inside the capability (decision 20) |
| R1-SIGNER, R3-CORE | Authorized ("interfaces now"); **not found** in `docs/research/refinement/` (only `r1-pure-witness.md` and `r1c-quarantined-store.md`) | `.claude/state.json:70` item 7 | The effect order (§3) and CAP-1 to CAP-8 are the inputs R1-SIGNER would refine |
| Decision C1, value grammar | **Open** | Kernel design R15 (`:398`) | `sig-rules` must refuse a malformed `next_epoch` with a rejection, not a crash, before signing (decision 7) |
| Pinned oracle | Fixed | `.claude/state.json:53`; `verification/witness_m2/rig.py:32` | The parity reference; an intentional divergence needs an owner decision first |
| SEC-EX-2026-001 backend restriction | In force until reviewed (no later than 2026-12-13) | `.claude/state.json:70` item 1; `:69` item 1 | `sig-key` signs through `ed25519-dalek` on the serial backend under the same build checks |

## 7. Open decisions for the owner

None is decided here. Recommendations are the author's only.

1. **Order of Sign and Record.**
   - Options: (A) as the reference: Sign → Record → Release (`:3303`, `:3305-3322`). (B) Record
     (authorized, with a barrier) → Sign → Release. (B) is an **analogy** with M2.1 spec 12.5
     (`2026-11-29-rust-witness-m2-design.md:1009-1046`), which governs witness receipts, not
     signer votes; nothing in the repository specifies (B) for the signer.
   - Recommendation: **(A)** for M4's first parity target. The safety argument for G5 does not need
     (B): re-signing is deterministic and the journal is replayed (Argued). Also, (B) diverges from
     the oracle and needs a recorded decision (`.claude/state.json:53`). Revisit if R1-SIGNER needs
     Sign ⇒ Durable(record).
2. **Durable evidence binding.**
   - Options: (a) store no receipts (reference, `:2628-2635`); (b) store the receipts in the D6
     transaction, in an additive table; (c) store their digests only.
   - Recommendation: **(b)**, so that "Authorized(e), bound to the exact evidence" can be checked
     after the fact. This is **compatible with recommendation 1**: under order (A) the receipts are
     in memory from D4 to D6, so they can be written in the D6 transaction. A crash at G5 loses
     them, and recovery collects replay receipts, which changes which receipts are stored, not
     whether the two fit. The schema change is a parity question for decision 13.
3. **Signer database durability.**
   - Options: `FULL` and `DELETE` as the reference; or `EXTRA` with readback, a directory-sync
     barrier and health, as M2.1 (`.claude/state.json:61`).
   - Recommendation: **the M2.1 discipline.** X3 is Open, and the witness analogue is a critical
     risk (`:147`).
4. **Signer quarantine.**
   - Options: in memory, cleared at start (`:2876`, `:3025`); or irreversible for the process,
     with a marker and a DG-Q-like restart gate.
   - Recommendation: **irreversible**, with the owner's trigger rule (`:71` item 2), and a
     deployment gate like DG-Q.
5. **Key custody and process boundary.**
   - Options: (a) as the reference, all seeds in every process; (b) one key file per validator,
     read only by a separate signer process that the node reaches over an authenticated local
     channel; (c) an HSM or TPM.
   - Recommendation: **(b) for M4**, with (c) left to M5 qualification. Seeds must never derive
     from public strings (`:802`).
6. **Proposals.**
   - Options: through the journal and fence; through `sig-key` only (custody, no fence); outside M4.
   - Recommendation: **through `sig-key`** (CAP-1). Fencing proposer equivocation is deferred to
     M6. Today proposals bypass everything (`:3831`).
7. **Value grammar (C1, R15).**
   - Options: validate `next_epoch` before any vote is signed; or keep the reference behaviour.
   - Recommendation: **validate before signing**, as the kernel design requires (`:398`). Today
     the signer can prevote a malformed value: `verify_proposal` checks only text, length and
     non-Nil (`:2854-2873`), and `next_epoch` is parsed only at `:2903`, `:3061` and `:3409`
     (Argued, by reading; also observed in uncommitted scratch, not in the repository). Then
     `advance_height` raises `ValueError` (`:1255-1259`, `:3409`).
8. **Clocks.**
   - Options: require `CLOCK_BOOTTIME` for every witness set, or for anchored sets only (`:2197-2204`).
     Separately: which clock drives the exchange deadline and the step timeouts.
   - Recommendation: **BOOTTIME required everywhere in Rust, failing closed**, and one clock family
     for all deadlines. Timeouts stay liveness-only (`:355`).
9. **Retransmit without witness contact (P3).**
   - Options: keep it; or re-attest before re-release.
   - Recommendation: **keep it**, producing a `ReleasableVote` only from a recorded slot (CAP-6). It
     is safe iff every recorded slot was backed (Argued).
10. **O6 halt.**
    - Options: in memory (`:2777`); or a durable halt marker.
    - Recommendation: **durable**, treated like quarantine.
11. **Registration window residual** (`.claude/state.json:52`).
    - Options: record it as accepted for M4; or close it with one window over QUERY and ADVANCE.
    - Recommendation: **record it as accepted.** It is liveness only (Argued in `:52`).
12. **O5.1.**
    - Options: no path and no reserved fields; or reserved journal fields.
    - Recommendation: **no runtime path and no reserved fields.** Version the journal schema so
      that a promotion can migrate it. O5.1 stays on HOLD.
13. **Parity scope and database interoperability.**
    - Options: parity on witness requests, signatures and released votes only; or also on journal
      and record rows and a shared database file, as for the witness (`.claude/state.json:62`).
    - Recommendation: **externally visible parity plus explicit migration.** Decisions 2 and 3 would
      change the schema.
14. **The external "non-bypassable signing authority" requirement** (`.claude/state.json:71` item 11).
    - It is not reconciled into the repository.
    - Options: wait for the ingest; or adopt §5 as the repository's own requirement now.
    - Recommendation: **adopt §5 now**, independently of the package.
15. **Start-up writes as authorization** (§3.3).
    - Options: leave repair and seeding as they are; or type them as `WitnessWrite` drawn only from
      the journal, the recorded history or the registration tuple (CAP-7).
    - Recommendation: **typed (CAP-7).**
16. **Does the permit own the key?** (§5, precedent)
    - Options: a permit as in M2 (a guard only); or the permit as the only route to the key.
    - Recommendation: **the only route** (CAP-1, CAP-2).
17. **P3/P4 signer suites in CI** (§2.2, not M4 references).
    - Options: keep them as non-normative history; or retire them once a Rust signer exists.
    - Recommendation: **keep them, labelled non-normative.** Retiring them edits an existing check
      and needs the owner's approval.
18. **A rollback-resistant anchor for the signer database.**
    - Options: none (rely on the fence: a rolled-back signer is a stale copy, safe with
      \|B_eff\| ≤ 1); or an AdvanceAnchor-style counter for the signer too.
    - Recommendation: **none in M4.** Count the signer's storage domain in the failure-domain
      analysis (§8) instead.
19. **Recovery authority.**
    - Question: who may clear a signer quarantine, and who may restore a signer database from a
      backup (which creates a stale copy)?
    - Options: the same operators as for witnesses; or a separate authority.
    - Recommendation: **a separate authority, and no single authority over a signer and two of its
      witnesses** (§8).
20. **Signing domains for M3-AUTH.**
    - Options: a vote-only `sig-key`; or `sig-key` typed by message kind with domain-separated
      contexts.
    - Recommendation: **typed by kind**, so that M3-AUTH can add signed requests without a second
      key path.
21. **Rust TLS client.**
    - Options: `rustls` client support from the already locked `rustls` and `ring`; or a new crate.
    - Recommendation: **the locked crates**. Any new dependency goes through the contract's
      age, advisory and owner rule.

**Count: 21 open decisions.**

## 8. Risks and the failure-domain constraint

### 8.1 The constraint

- With n = 4 witnesses and threshold q = 3, two quorums share 2q − n = 2 witnesses. The fence
  needs one honest, non-forgetful witness in every intersection, so **|B_effective| ≤ 1**, counting
  Byzantine and forgetful witnesses together (`.claude/state.json:71` item 4; `:147`).
- This is **Argued** in maths §5.3 (`:253-257`) and in the R3-FENCE ruling (`.claude/state.json:70`
  item 7).
- It is **Model-checked** in the negative direction: with two witnesses restored to a stale copy's
  state, NoConflict is violated in 16 states (`x_restore`, `formal/witness_fence/README.md:83`).
- A correlated outage is an availability problem. A correlated loss of acknowledged state is a
  safety problem. Administrative separation alone does not establish independence
  (`.claude/state.json:71` item 4).

For M4, a validator's **signer** storage counts too, as follows (Argued):
- a signer whose database rolls back is a stale copy;
- Lemma 3 (maths §5.6) keeps it from starting only while at most one of its witnesses is faulty;
- so one event that rolls back the signer and two of its witnesses exceeds the bound, even though
  each witness alone is within it.

### 8.2 Domains

The availability figures cited are **modeled at illustrative rates, not measured**
(`docs/research/availability/o13-full.md` §5 and §6).

| Domain | What correlates | Safety effect (\|B_eff\|) | Availability effect | M4 requirement (Open (proposed)) |
|---|---|---|---|---|
| **Power** | Witnesses, or the signer and witnesses, on one supply | A power loss with uncertain durability can make several witnesses forgetful at once (`.claude/state.json:147`, `:151`). X3 adds the signer | O13-F "correlated power" rows: 22.00 to 23.97 h/yr down at 1e-4 per site | No signer shares a power domain with two or more of its witnesses unless the domain passed power-loss qualification; signer database under the M2.1 durability discipline (decision 3) |
| **Storage** | A shared array or filesystem | Shared storage uncertainty takes \|B_eff\| past 1 in one event (`:151`) | O13-F "correlated storage", shared at 1e-4: 41.95 h/yr | No storage shared between a signer and any witness of its key, or between two witnesses; the signer's quarantine follows the trigger rule |
| **Virtualization** | One hypervisor or snapshot system | A snapshot restore of the signer is a stale copy. A restore of two witnesses is the `x_restore` violation (Model-checked). A hypervisor pause breaks the timing bound (`:503-504`) | Host loss takes all co-hosted parts down | No VM snapshot or restore of a signer or witness outside the recovery procedure; BOOTTIME required (decision 8); a host carries at most one witness of a key and never its signer plus a witness |
| **Cloud administration** | One account or operator able to stop, snapshot or restore several machines | One administrative action can create \|B_eff\| = 2. Administrative separation alone is not independence (`:71` item 4) | Mass stop | Separate administrative principals for the signer and each witness; no principal can restore two witnesses of one key |
| **Hardware custody** | Who can read key material | A stolen validator key signs outside the fence: votes carry no receipt (`:996-1012`), so this is a Byzantine validator, not a witness fault. Custody of two witness keys by one party is \|B_Byzantine\| = 2 | – | CAP-1 and decision 5; witness keys under separate custody; custody compromise belongs to a separate adversarial model (`o13-full.md` header) |
| **Network** | One path, DNS or proxy | Pinned mTLS on each exchange (`:2260-2261`). Requests are authenticated by TLS pin only (O14) | O13-F asymmetric partition rows; change 37 deadlines | One deadline clock (decision 8); the M3-AUTH decision (20) for request authentication |
| **Recovery authority** | Who restarts quarantined parts and restores backups | A restore of a signer database from backup creates a stale copy. One authority over several witnesses can make several forgetful. DG-Q's marker sits on the faulted storage (`:150`) | O13-F "constrained recovery": serial recovery at 72 h reaches 220.72 h/yr | Decision 19; DG-Q for the signer if decision 4 is taken; no automatic restart after a quarantine exit |

### 8.3 M4 risks

| # | Risk | Source | Label |
|---|---|---|---|
| M4-R1 | Signing reachable outside the verified sequence (open risk (c)) | `.claude/state.json:160` | Argued (by reading `:2678-2692`); Measured in uncommitted scratch, not reproducible from the repository (`.claude/state.json:160`); Open for Rust |
| M4-R2 | Every process holds every seed; seeds derived from public strings | `:3558`, `:802` | Code reading; R13 |
| M4-R3 | Power loss on the signer database (X3) | §4.2 | Open |
| M4-R4 | Start-up repair or seeding writes outside a typed path | `:2554`, `:2580`, `:2592`, `:2597-2608` | Argued |
| M4-R5 | Malformed value crashes or is signed (R15) | `:1255-1259`; kernel design `:398` | Code reading; Open until C1 |
| M4-R6 | Verification outside STRICT-1 until M3-07 exists | §6 | Open |
| M4-R7 | Constant-time behaviour of the Rust signer not measured | `docs/research/woven-maths-current.md:803` | Open |
| M4-R8 | Backend restriction SEC-EX-2026-001 still in review | `.claude/state.json:70` item 1 | Open |
| M4-R9 | Hosted CI never observed | `.claude/state.json:72` | Open |
| M4-R10 | Parity is agreement on exercised cases only | `docs/research/woven-maths-current.md:799-801` | Measured within cases; Open beyond |
| M4-R11 | G5 has no SIGKILL coverage | §4.1 | Open |
| M4-R12 | The reference's stale docstring (`:3375-3378`) could mislead a port | `:2535`, `:2550` | Code reading |

## 9. What this document is not

- It contains no M4 code and edits no runtime, test or formal file.
- It runs no suite, TLC model or crash matrix. Recorded results are cited as recorded.
- It does not close OD-14, O14, DG-Q, decision C1, O5.1 or any owner decision.
- "Model-checked" here always names an abstract model and its configuration. Nothing here is a
  statement about the code beyond the cited lines and the recorded runs. Production is NO-GO.
