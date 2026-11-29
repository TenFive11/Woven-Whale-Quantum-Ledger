# Assumption A (hardware anchoring): formal and engineering requirements (M5 preparation)

Date: 2026-11-29. Status: **research only; a requirements package**. Nothing in this document is
implemented. Hardware anchoring is milestone M5 (`docs/superpowers/specs/2026-11-28-rust-kernel-design.md`
§6, line 364; M2 spec §2 and §10). O5.1 stays on hold for runtime implementation. Production stays
NO-GO. The owner's direction: "Assumption A — Hardware anchoring: High — Prepare formal and
engineering requirements".

Status labels, used for every claim below and for nothing else: **Proved**, **Model-checked**
(with "complete" or "bounded, not complete"), **Measured**, **Argued**, **Open**. Where a claim
is new in this document and has not been reviewed, it says "Argued here".

External primary sources (TPM 2.0 specifications, HSM documentation, papers) are not in the
repository and were not fetched. Every statement that rests on one is marked **unverified here**.
The list is in §6.

---

## 1. Assumption A as it is used today

### 1.1 The current wording

- **Maths §5.10** (`docs/research/woven-maths-current.md`, lines 397 to 400), the defining text:

  > Per witness: identity, generation `g`, a counter `n` that rises with every acknowledged write,
  > and per key `(c_k, h_k, seq_k, sd_k)`, where `sd_k` is SHA-256 over the whole tuple
  > `(key, h, seq, mr, lr, lv, digest)`. Assumption **A**: no fault rolls the anchor back (a TPM or
  > HSM in deployment; a file the tests never restore here).

- **O5 design** (`docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`, lines 49 to 52):

  > In the testnet the anchor is a file in a directory the tests never restore, written atomically
  > (temporary file, fsync, rename, directory fsync). That it cannot be rolled back is the **trust
  > assumption**, the part a TPM or HSM supplies; a negative control shows that the result depends
  > on it.

- **The model** (`formal/witness_fence/WitnessAnchor.tla`, lines 15 to 16): "Wipes and restores do
  not touch it (the trust assumption: a TPM or HSM counter with a state digest)."
- **The code** (`verification/run_p5_multiheight_testnet.py`, `WitnessAnchor` docstring, lines 1433
  to 1443): "In deployment this is a TPM 2.0 NV counter with an NV index, or an HSM. Here it is a
  file in a directory of its own ... that a restore of the witness cannot roll it back is the trust
  assumption."
- **The tests** (`verification/test_p5_witness_anchor.py`, lines 16 to 18): "The anchor is simulated
  (a file the tests never restore); that it cannot be rolled back is the trust assumption a TPM or
  HSM supplies."
- **Lemma 5** (maths §5.11, line 537) and the O5.1 design
  (`docs/superpowers/specs/2026-11-26-o5-1-recovery-design.md`, line 81) cite it as "assumption A".
- **The M2 durability ruling** (M2 spec §5, lines 357 to 358, owner text): "Hardware anchoring and
  protection against malicious storage rollback remain within milestone 5."

### 1.2 What "the anchor" is today, read precisely

Five facts from the code and the model shape the requirements. Each is **Measured** by reading
the files named.

1. **A is about the whole anchor document, not a counter alone.** The testnet anchor is one JSON
   file: `{anchor, witness_id, generation, origin, enrolled_at, counter, seed_required, keys,
   quiet_done}`, with one record `(c, h, seq, sd)` per key (runner lines 1450 to 1478, 1505). A
   hardware counter holds a number. A deployment therefore has to say where the per-key records
   live and how they are tied to the counter (FA-2 and owner decision OD-1).
2. **One counter per witness, across all keys.** `advance` raises `counter` by one for every
   write, whatever the key (runner lines 1569 to 1588). Every anchored write of a witness is
   serialized through it (EA-2).
3. **The testnet anchor shares the witness's storage assumptions.** The file is written with
   `fsync`, `os.replace` and a directory `fsync` (runner lines 1480 to 1497). Under power loss it is
   as durable as the filesystem is honest: the same assumptions as R_power (maths §5.13). It is no
   evidence for A against power loss or against an actor who restores the host image.
4. **The testnet witness key lives beside it.** The witness reads its Ed25519 seed from its
   configuration file (`seed_hex`, runner line 1854). A restore of the whole host image restores
   the key and the anchor together, which is a rollback with valid signatures. A excludes this by
   assumption; nothing enforces it (FA-3).
5. **In the model, A is a frame condition, not a checked property.** `Wipe` and `Restore`
   (`WitnessAnchor.tla` lines 247 to 260) change `anch` only under `ANCHOR_ROLLBACK`. The anchor is
   the value itself (no counter, no records, no device), and `Deliver` performs the anchor update
   and the receipt in one atomic step. `NeverForgets` (line 307) therefore checks that no honest
   action of the model moves `anch` backwards. It does not check any device.

### 1.3 Everything in the repository that depends on A

| # | Result, check or argument | Path | How it depends on A | Status today |
|---|---|---|---|---|
| D1 | Lemma 4: an honest anchored witness never forgets | maths §5.10, lines 406 to 410 | Its argument is "the anchor ... only goes forward" | Argued; `NeverForgets` Model-checked in the runs of D7 |
| D2 | Consequence: a wiped or restored witness is honest with a cold cache, not faulty for §5.3 and Lemma 3 | maths §5.10, lines 411 to 415 | Follows from Lemma 4 | Argued; Model-checked complete in reduced models, bounded in the full model (D7) |
| D3 | Seeding from every other witness after re-enrollment | maths §5.10, lines 416 to 423; O5 design "Seeding" | "one of them is honest and never goes back" | Argued; Model-checked complete (`an1_liar_replace`, one operation per copy) |
| D4 | The quiet period's record `quiet_done` (change 37) | maths §5.10a; runner `QuietPeriod`, `mark_quiet_done` | The record is stored in the anchor | Measured (`test_p5_round_deadline.py`). That a rollback of `quiet_done` to false is safe (it only lengthens the period) is Argued here |
| D5 | Lemma 5 (O5.1 backing) | maths §5.11, line 537; O5.1 design line 81 | Stated "with anchored witnesses (assumption A)" | Argued |
| D6 | O5.1 gate model: no conflicting starts | `formal/witness_fence/WitnessRecoveryTime.tla` and its README | Re-enrolment loses the anchor; honest witnesses never go back | Model-checked within a horizon (complete runs listed in maths §5.11); Argued beyond it |
| D7 | `WitnessAnchor.tla` safety runs: `an_restore`, `an_s2r_wipe_stray`, `an_f2r_restore`, `an_f2r_wipe_stray` (reduced, complete); `an1_liar_replace` (full model, one operation per copy, complete, 37,618,856 distinct states); `an_f2_restore`, `an1_f2_wipe_restore` (full model, bounded, not complete) | `formal/witness_fence/cfg/an*.cfg`, `results/an*.out`, README lines 135 to 194 | A is the frame condition of §1.2 item 5 | Model-checked as stated (result files read for this document) |
| D8 | Necessity of A: `an_rollback_restore` | `cfg/an_rollback_restore.cfg`, `results/an_rollback_restore.out` | Restores reach the anchor too | Model-checked: `NoConflict` violated (README: 16 states) |
| D9 | `WitnessRecovery.tla` (O5.1): every anchored run | `formal/witness_fence/WitnessRecovery.tla` lines 26 to 27, 118, 346 | Inherits D7's frame condition | Model-checked as in maths §5.11 (complete only without faults, one operation per copy) |
| D10 | Real-process anchor suite: residual refusals, anchored-only answers, missing or foreign anchor refused, re-enrollment and seeding | `verification/test_p5_witness_anchor.py` | Its own header calls A the trust assumption; the file is never restored | Measured on the file anchor |
| D11 | O5.1 regression tests (32) on anchored processes | `verification/test_p5_recovery_o5_1.py` | Anchored witness sets only | Measured on a test oracle, not an implementation |
| D12 | Anchored mode fails closed without `CLOCK_BOOTTIME` | `verification/test_p5_round_deadline.py`; maths §5.10a | Applies to anchored endpoints | Measured |
| D13 | Anchored crash matrix (826 cases, 0 anomalies, 42 waits) and the controlled replay | `docs/research/probes/recovery-o5-1/`, `docs/research/probes/fence-limits/crash_matrix.py --anchored` | Anchored witnesses whose file is never rolled back | Measured |
| D14 | Claims on the anchor | `docs/research/claims.jsonl` c070 to c074 (c073: "The anchor's results rest on the anchor not being rolled back"), c083, c085 to c087, c093, c095 | As D7, D8, D10, D13 | Recorded there as confirmed (not re-checked here) |
| D15 | Change 36 limits, item (1) | `.claude/state.json` line 133 | "safety rests on assumption A ..., which a TPM 2.0 NV counter with an NV index or an HSM must supply"; TPM NV write latency and wear unmeasured | Recorded risk |
| D16 | Risk register: watermark loss under power failure | `.claude/state.json` line 136 | Lists "qualified storage and hardware anchoring (deployment, M5)" as the mitigation; F2 (a directory replaced under an uncertain store) left to milestone 5 | Recorded risk; mitigation Open |
| D17 | The fence's fault budget `|B_eff| ≤ 1`, `B_eff = B_Byzantine ∪ B_forgetful` | M2 spec §5, line 406; maths §6.6 | A is the route by which database faults stay out of `B_forgetful` | The budget's arithmetic is Proved under the §6.6 model; the link to A is Argued (D2) |
| D18 | O5's remaining acceptance: "a real TPM or HSM behind the anchor" | maths §10, row O5 | Names the hardware as outstanding | Open |

Not dependent on A: the P2 TLA+ core (`formal/formal_p2_corrected/`), the unanchored fence
results of maths §5.9, the R1 refinement ("The anchored witness (protocol 3) is outside R1",
`docs/research/refinement/r1-pure-witness.md`, line 933) and the M2 Rust witness, which is
unanchored (M2 spec §10).

### 1.4 Gaps found while reading

- **G1. No model run combines a liar with a wiped or restored anchored witness.** Every
  configuration in `formal/witness_fence/cfg/` with a non-empty `Liars` has empty `Wipers` and
  `Restorers` (checked by listing all of them; the only liar combinations are with `Replacers`:
  `an1_liar_replace`, `an1_liar_replace_seed2`, `rc1_liar_replace`). D2's claim that, under A,
  restored witnesses plus one liar are within the threshold therefore rests on Lemma 4's argument
  and on the real-process test `test_two_exact_restores_with_a_liar_are_refused` (Measured), not
  on a model run. Status: **Open** for the model.
- **G2. The properties an anchor must have beyond "not rolled back" have no model.** Freshness,
  binding to the key, behaviour across power loss and attestation (FA-2 to FA-6 below) are
  outside every model in the repository. Status: **Open**.
- **G3. The testnet's evidence is for a file anchor.** The anchored cost (+3.4 ms median per
  signed operation, `probes/witness-anchor/anchor_cost.out`, 120 operations per arm) is Measured
  for a file. Nothing is measured on a TPM or HSM.
- **G4. Signers cannot tell a hardware-anchored witness from one that only speaks protocol 3.**
  A witness operator could run a file anchor that is restored with the host image. Nothing in
  protocol 3 shows otherwise (FA-6).

---

## 2. Formal requirements

### 2.1 Notation

For a witness `w` enrolled under generation `g` with signing key `K_{w,g}`:

- `α_w(t)` is the anchor state `w` acts on at time `t`: `(id, g, origin, n, seed_required,
  quiet_done, rec)`, with `rec : Key → (c, h, seq, sd)`.
- `N_w(t)` is the value of the hardware counter, where the design has one.
- `Rcpt_w(k, x, t)`: `w` emits signed evidence (a receipt, a replay receipt or a QUERY answer) for
  state `x` of key `k` at `t`. `sd(x)` is the state digest of maths §5.10.
- `AnchorCommit_w(k, sd, t)`: the device has accepted an advance of `rec(k)` to `sd` and returned
  success at `t`.
- The anchor order `α ⪯ α'` holds iff `id`, `g` and `origin` are equal; `n ≤ n'`;
  `seed_required' ⊆ seed_required`; `quiet_done ⇒ quiet_done'`; and for every key `k` in `rec`,
  `k` is in `rec'` with `h ≤ h'` and `seq ≤ seq'`, and `sd = sd'` when `(h, seq) = (h', seq')`.

"In-scope fault" means any fault listed as in scope in §4.1.

### 2.2 The requirements

**FA-1. Rollback resistance (monotonic anchor).**
For every in-scope fault and all `t₁ < t₂` at which `w` reads its anchor (to answer, to decide a
request or at open), `α_w(t₁) ⪯ α_w(t₂)`. Otherwise `w` refuses to act on any anchor state at
`t₂` (FA-5's lost-anchor outcome).

- *Discharges:* Lemma 4 and `NeverForgets` (D1). With FA-2, FA-4 and FA-5 it is what keeps an
  honest witness out of `B_forgetful`: a wipe, a restore, a power-loss rollback or corruption of
  its database leaves it up with a cold cache (anchored-only answers, D2) or unavailable, never
  forgetful. `B_forgetful` then holds only witnesses whose anchor itself violates FA-1 or FA-3
  without detection. Argued here, from D2.
- *Model:* `WitnessAnchor.tla` assumes FA-1 as a frame condition (§1.2 item 5). What follows from
  it is Model-checked as in D7. That it is needed is Model-checked (`an_rollback_restore`
  violated, D8). That a given device satisfies it: **Open**. Proposed model: a refinement of
  `anch` by a device counter plus records outside the device, with crash, power-loss and restore
  actions, checked to preserve `NeverForgets` under the refinement mapping (G2). Not written.

**FA-2. Freshness: the anchor state acted on is the newest committed one.**
At open, and after any anchor error, `w` accepts a stored anchor state `α` only if `α` is
authenticated under a key bound to `(w, g)` (FA-3) and `α.n = N_w` exactly.
- `α.n < N_w`: the records are stale (a rollback of the storage outside the device). Refuse.
- `α.n = N_w + 1`: an advance whose device step never committed. By FA-4 no evidence for it was
  emitted, so `w` may fall back to the retained authenticated state with `n = N_w`, if one exists.
- Anything else, or no authenticated state with `n = N_w`: lost anchor (FA-5).

FA-2 applies to designs that keep the records outside the device (OD-1). If the device holds
every record, FA-2 reduces to FA-1.

- *Discharges:* extends FA-1 from the counter to the records. It is the O5 acceptance text's
  "a counter not bound to the state is not enough" (maths §10, row O5) made precise.
- *Model:* none. Testnet: the file is the whole anchor. `_check` enforces internal consistency
  (each record's `c` in `1..counter`, all distinct), Measured by
  `test_an_anchor_whose_records_disagree_with_its_counter_is_refused`. Freshness against an
  independent counter: **Open**.

**FA-3. Binding of counter and records to the witness identity, generation and key
(no clones).**
(a) At most one anchor exists per `(w, g)`.
(b) `K_{w,g}` signs evidence only in a process that holds that anchor: for every
`Rcpt_w(k, x, t)` signed under `K_{w,g}` there is an `AnchorCommit` of that one anchor as in FA-4.
Candidate mechanisms: the key is generated in the device, or sealed to it, or the device's
authenticator key is the signing key (OD-1).
(c) An anchor of another `(w', g')` is refused.
(d) A lost anchor is never recreated under the same `g`. Recovery is re-enrollment under `g + 1`
with a new key.

- *Discharges:* the generation pinning of protocol 3 (signers pin `g` and the key) and the
  seeding argument (D3), both of which assume one history per `(w, g)`. A cloned witness (a host
  image with key and anchor copied) is two independent anchors behind one key, which a signer
  sees as one witness that went back. That is in `B_forgetful`.
- *Model:* generations and `Replace` are modelled; cloning a witness is not: **Open**. Testnet:
  (c) and (d) Measured (`test_a_missing_or_foreign_anchor_is_refused`,
  `test_a_witness_whose_anchor_is_missing_refuses_to_start`; `create` refuses an existing file,
  runner line 1504). (a) and (b): **Open**. The testnet key sits beside the anchor (§1.2 item 4).

**FA-4. The anchor advance precedes the evidence (invariant R_anchor).**
`Rcpt_w(k, x, t) ⟹ ∃ t' < t : AnchorCommit_w(k, sd(x), t')`, and at signing time
`α_w.rec(k).sd = sd(x)`. For a replay or a QUERY the commit is the earlier one. The M5 sequence
would extend §12.5 of the M2 spec:
Intent → AnchorCommit → (row commit, barrier) → AuthorizeReceipt → Sign → Emit. Whether the row
commit and the barrier must still precede `Sign` once the anchor is the authority is OD-6.

- *Discharges:* Lemma 4's premise, "the anchor is advanced before the receipt". Under FA-1 to
  FA-5, a database commit that is lost or rolled back costs plaintext (a cold cache), not safety.
  So R_power of the database stops being a safety obligation and becomes an availability one.
  Argued here. It holds only for witnesses whose anchor is outside the failing storage (FA-10).
- *Model:* `Deliver` performs `Put` and the receipt in one step, so the order is an abstraction
  whose correspondence to the code is Argued. Testnet: Measured by unit tests
  (`test_a_crash_before_the_anchor_drops_the_intent`,
  `test_a_crash_after_the_anchor_completes_the_write`). A SIGKILL between intent, anchor and row
  is not tested (`.claude/state.json` line 133, item 6). Rust: **Open**.

**FA-5. Behaviour across crash and power loss: never below a receipted state.**
For a crash or a power loss at any point of an advance from `α` to `α'`, the state `w` accepts
after restart is `α` or `α'`, never a mixture and never below `α`. If it is `α`, no evidence for
`α'` was emitted (from FA-4). A success return from the device implies that the advance survives
power loss. If neither `α` nor `α'` can be established (FA-2), the anchor is lost: `w` refuses to
start and is re-enrolled. That outcome costs availability, never safety.

- *Discharges:* moves the §6.6 `B`-target shock ("a silent loss of acknowledged state, for
  example correlated power loss under a lying `fsync`") to an unavailability event. A lost anchor
  is unavailable until re-enrollment and seeding. Argued here. Two lost anchors in one set cannot
  be seeded (maths §5.10, Costs), so a correlated power loss that loses two anchors stops those
  keys until an out-of-band decision (OD-9).
- *Model:* no witness model has a power-loss action: **Open**. The re-enrollment states are not
  in the §6.6 chain: **Open**. Testnet file anchor: atomic rename under an honest `fsync` is
  Argued; power loss not Measured.

**FA-6. Attestation of code identity and of the key–anchor binding.**
Before the roster act admits `K_{w,g}` as an anchored (protocol 3) witness, there is evidence
rooted in the anchor device that:
(a) `K_{w,g}` is held by, or sealed to, the device;
(b) it is usable only by a measured, approved build of the anchored witness;
(c) it is bound to the anchor of FA-3.
Verification happens at enrollment at least. Whether it is repeated is part of OD-3.

- *Discharges:* not a reduction of `B_Byzantine`: a compromised approved host is still a liar.
  It makes "anchored" checkable (G4), so a witness that runs unanchored, or with a file anchor,
  cannot be counted as anchored. That bounds the undetected entries into `B_forgetful` from
  misconfiguration. Argued here.
- *Model:* none. It needs a protocol model of enrollment (a tool such as Tamarin or ProVerif;
  neither is in the repository). **Open**. Whether FA-6 is in M5 at all is OD-3.

**FA-7. Monotone auxiliary fields.**
`id`, `g` and `origin` never change. `seed_required` only shrinks, and only by a seed or a write
of that key. `quiet_done` moves only from false to true, and only after a whole quiet period on
the witness's elapsed-time clock (change 37). These fields are covered by FA-1's order `⪯`. A
rollback of `quiet_done` to false is safe because it lengthens the period. An early true is not
safe.

- *Discharges:* the quiet period of maths §5.10a (D4) and the "silent until seeded" rule of D3.
- *Model:* the quiet period is modelled as removing old receipts at `Replace`. The field itself is
  not modelled: Argued. Testnet: Measured (`_check`; `test_a_reenrolled_anchor_needs_each_listed_key_seeded_once`;
  `test_p5_round_deadline.py`).

**FA-8. Counter range.**
`N_w` never wraps or saturates within the witness's service life (EA-3). On exhaustion `w`
refuses all evidence and is re-enrolled. Status: **Open** (the testnet counter is an unbounded
Python integer).

**FA-9. No safety dependence on an anchor clock.**
No safety property may rely on a clock inside the anchor device unless a model includes that
clock with its rate error and reset behaviour. Round deadlines, decision windows and the quiet
period stay on the clocks change 37 fixed. Status: Argued (the current code reads no anchor
clock); any later use is **Open**.

**FA-10. Independent anchor fault domains.**
No device, HSM partition, hypervisor or storage holding anchor state serves two witnesses of one
set. A single fault, rollback or compromise of one domain then affects at most one witness.

- *Discharges:* `|B_eff| ≤ 1` against a correlated anchor fault. In the §6.6 model a `B`-target
  shock on a 2-member class takes `|B_eff|` from 0 to 2 in one event (Proved under that model);
  an anchor domain shared by two witnesses is such a class.
- *Model:* `verification/availability_ctmc.py` can express anchor domains as storage classes.
  No anchor-specific run exists: **Open**. Deployment side: DG-A2.

### 2.3 Summary

| Req | What it states | Discharges | Model | Status |
|---|---|---|---|---|
| FA-1 | anchor never goes back under in-scope faults | Lemma 4, `NeverForgets`; database faults out of `B_forgetful` | `WitnessAnchor.tla` (assumed); `an_rollback_restore` | consequences Model-checked (D7); necessity Model-checked (D8); device **Open** |
| FA-2 | records accepted only with `n = N_w` and authenticated | FA-1 for the records | none | **Open** (internal consistency Measured) |
| FA-3 | one anchor per `(w, g)`; key usable only with it | generation pinning, seeding | generations modelled, clones not | (c), (d) Measured; (a), (b) **Open** |
| FA-4 | anchor commit before signed evidence | Lemma 4's premise; R_power demoted to availability | atomic step in the model | Argued (model); Measured (unit, testnet); Rust **Open** |
| FA-5 | crash or power loss: old or new state, or lost anchor | `B`-target shock becomes unavailability | none | **Open** |
| FA-6 | attested key–anchor–code binding at enrollment | makes "anchored" checkable | none (protocol model needed) | **Open**; scope is OD-3 |
| FA-7 | auxiliary fields monotone | quiet period, seeding | partly | Measured (testnet); Argued (model) |
| FA-8 | counter never wraps | FA-1 over service life | none | **Open** |
| FA-9 | no safety use of an anchor clock | change 37 bounds unchanged | `WitnessRecoveryTime.tla` has no anchor clock | Argued |
| FA-10 | one witness per anchor fault domain | `|B_eff| ≤ 1` against correlated anchor faults | `availability_ctmc.py` (expressible) | **Open** |

Formal work that would close the Open items, none started: the refinement model under FA-1; a
configuration with one liar and two restored anchored witnesses (G1); a power-loss action
(FA-5); a complete run of `an_f2_restore` (now bounded, 69,634,978 distinct states, not
complete); re-enrollment states in the §6.6 chain.

---

## 3. Engineering requirements: acceptance criteria for M5

### 3.1 Parameters (values are owner decisions, OD-5)

| Symbol | Meaning |
|---|---|
| `L_adv` | latency of one anchor advance (call to success return) on the target device |
| `L_max` | bound on the p99 of `L_adv` |
| `L_op` | latency of one signed witness operation, anchored |
| `R_min` | sustained anchored writes per second per witness that M5 must support |
| `T_soak` | duration of the throughput run |
| `E_dev` | write or increment endurance of the device (vendor figure, unverified here, or measured) |
| `Y_life` | service life of one enrollment |
| `k_safety` | endurance margin factor |
| `N_s` | samples per latency arm |
| `N_pl` | physical power-loss cycles |

Fixed by the current code and not parameters: the exchange deadline is 1.5 s
(`WITNESS_EXCHANGE_DEADLINE_S`), the round limit 2.5 s, the decision window 4.0 s, the quiet period
5 s and `CLOCK_RATE_ERROR = 0.001` (runner lines 1413, 2070 to 2100).

### 3.2 Criteria

**EA-1. Latency.** On the target device, measure p50, p95, p99 and max of `L_adv`, and of `L_op`
anchored against unanchored, `N_s` samples per arm, arms alternated (as `anchor_cost.py` does).
- Accept iff p99(`L_adv`) ≤ `L_max`, and the max of `L_op` stays below the 1.5 s exchange deadline
  with a margin the owner sets.
- A slow anchor yields silence (a round that runs out backs nothing, maths §5.10a), never a
  safety violation. The spread bound `SPREAD < QUIET` counts receipts read within the round, so
  anchor latency does not enter it. Argued here.

**EA-2. Throughput.** The single counter serializes every write of a witness across all keys
(§1.2 item 2).
- Accept iff the witness sustains `R_min` anchored writes per second for `T_soak` with the EA-1
  bounds met.
- When saturated, the witness gives silence or a refusal, never a receipt without an
  `AnchorCommit`.

**EA-3. Endurance and counter range.** Accept iff `R_min · Y_life · k_safety ≤ E_dev`, and FA-8
holds over `Y_life`. The witness reports its counter value so an operator can track it against
the budget. Device endurance and rate limits for NV writes or counter increments are vendor
properties, unverified here (state.json line 133: "unmeasured here").

**EA-4. Anchor unavailable at start.**
- The witness refuses to start, with a distinct exit status and message.
- It never falls back to unanchored mode or to protocol 2.
- A planted downgrade is detected (EA-11).

**EA-5. Anchor error or timeout during an advance.**
- No evidence is emitted for that request.
- The outcome is classified as either *known not applied* (the device reports no change) or
  *uncertain*.
- An uncertain outcome is resolved only by FA-2 at the next open. Until then the witness emits no
  evidence for any key (proposal; the classification is OD-2).

**EA-6. Anchor rollback (planted, on the target device).** Real-process tests restore everything
outside the device:
- the database;
- the record store outside the device;
- the whole host or VM image, including any software or virtual TPM state the hypervisor holds.

Accept iff every case is refused at open (FA-2) or shown impossible on that device. The
unanchored and file-anchor arms must reproduce the residuals, as `UnanchoredControlTest` and
`an_rollback_restore` do today. The `AnchoredResidualTest` and `ReenrollmentTest` scenarios of
`test_p5_witness_anchor.py` are re-run against the hardware anchor.

**EA-7. Anchor clock faults.**
- If no anchor clock is used (FA-9), a check shows the code reads none.
- If one is used (OD-7), tests cover a step, a rate error above `ρ` and a device reset, and the
  model of FA-9 is required first.
- Host clock faults stay as change 37 bounds them (hypervisor pause untested, maths §5.10a).

**EA-8. Interaction with M2.1 quarantine (M2 spec §12.3).** Proposed classification, for the
owner to decide (OD-2):

| Anchor outcome | Proposed effect | Why |
|---|---|---|
| advance uncertain (error or timeout after the request reached the device) | `Quarantined(AnchorUncertain)` for the life of the process; marker; exit 3 on restart until an operator acts | the analogue of a `COMMIT` that returns an error, already a quarantine reason |
| advance known not applied (refused before any state change) | `storage_error` for that request; no quarantine | nothing is uncertain |
| verification fails at open (FA-2: stale, foreign, unauthenticated) | refuse to start, with a message distinct from the quarantine marker; lost-anchor procedure | possible rollback or tamper, not a storage-health fault; re-enrollment, not operator recovery, may be the only safe exit |
| runtime read lower than the cached state | quarantine and alert; never cleared within the process | an FA-1 violation in progress |
| device unavailable at start | refuse to start (EA-4) | — |

  Regression rows, analogous to Q1 to Q9:
  - QA1: uncertain advance → no evidence.
  - QA2: a later successful advance does not clear the quarantine.
  - QA3: exact replay after the fault → no evidence.
  - QA4: QUERY after the fault → no signed answer.
  - QA5: restart after the fault → exit 3.
  - QA6: a planted bypass is detected.

  Two observations, both Argued here:
  - Under FA-1 to FA-5 and FA-10, a database storage fault no longer makes a witness forgetful,
    even if DG-Q fails (the restarted witness reconciles against the anchor and drops rows that
    disagree). The safety role of DG-Q, the `q_leak` edge `Q → B` of §6.6, then shrinks to faults
    in the anchor's own state.
  - The quarantine marker could live in the anchor device, which would make the restart refusal
    local instead of a deployment gate (OD-4).

**EA-9. Key and counter provisioning.**
- **Enrollment.**
  - The anchor is created for `(w, g, origin)` and never over an existing one.
  - The counter's starting value is recorded as the anchor's base. A device counter need not
    start at 0 (unverified here).
  - `K_{w,g}` is generated in the device or bound to it (FA-3).
  - The enrollment record carries the attestation evidence if FA-6 is in scope.
  - The signers' witness sets are updated by a roster act.
- **Re-enrollment.** `g + 1`, a new key and `seed_required` listing every key that existed. The
  witness is silent for those keys until seeded, as now. The old key is retired, with evidence
  that the old generation's key can no longer sign (OD-8).
- **Decommission.** The anchor and key are destroyed, or are shown unusable.
- **Two lost anchors in one set.** A written out-of-band procedure is required (OD-9). Today the
  keys wait.

**EA-10. Crash and power-loss matrix.**
- SIGKILL at every boundary of intent, AnchorCommit, row, barrier and Sign. This closes "witness
  crashes between intent, anchor and row are unit-tested, not SIGKILL-tested"
  (`.claude/state.json` line 133).
- Physical power loss on the target hardware with the device in place, `N_pl` cycles.
- Accept iff, after every cut, no evidence was emitted for a state the restarted witness does not
  hold or exceed (FA-5), and every cut ends in a valid state or in a lost anchor.

**EA-11. Planted faults (each caught by an aimed test):**
1. signing before AnchorCommit;
2. FA-2's check skipped (an `n < N_w` state accepted);
3. a record of another `(w', g')` accepted;
4. an anchor in storage the test restores;
5. a quarantine on an anchor error cleared by a later success;
6. a silent downgrade to unanchored mode or protocol 2;
7. `quiet_done` set before the quiet period has run;
8. a second anchor created for one `(w, g)`.

**EA-12. Compatibility.** The pinned Python client, counting protocol 3, is the acceptance oracle,
as in M2. Receipts of the Rust anchored witness are compared with change 36's for the same
requests. Every divergence is listed as a known difference with its reason (OD-10).

**EA-13. Recorded build and device facts.** The device type, its firmware version and the
attributes of its counter and record storage go into the evidence package, as reported by the
device. That report is unverified unless FA-6 attests it.

**EA-14. Independence.** An inventory shows one anchor fault domain per witness (FA-10, DG-A2).

---

## 4. Threat model and assumptions

### 4.1 In scope (A must hold, or the fault must be detected)

- Restore of a witness's database, file system, backup or VM snapshot, including restores done
  by an operator with full storage access.
- Wipe of the database.
- Process crash and SIGKILL at any point.
- Power loss, including correlated power loss across witnesses, with a lying `fsync` on the
  database storage.
- Manipulation of the storage namespace, such as a directory replaced under an uncertain store
  (state.json line 136, F2: "milestone 5").
- Cloning of a host image with its key and anchor (FA-3).
- Replay of old answers during seeding (the nonce, as now).
- One Byzantine witness (`|B_Byzantine| ≤ 1`).
- Operator error: automatic restart of a quarantined witness (DG-Q); re-enrollment under the old
  generation.

### 4.2 Out of scope (proposed; for the owner to confirm, OD-11)

- Physical attacks on the device: bus interposers, fault injection, decapsulation and side
  channels.
- A compromised vendor: backdoored firmware, forged endorsement certificates and supply-chain
  substitution.
- More than one Byzantine witness, or one Byzantine witness together with an FA-1 violation at
  another.
- A host compromise that uses the device as an oracle. This is in scope as `B_Byzantine` and
  counted, but not defended beyond the threshold.
- Denial of service against the device, beyond the requirement that it yield silence (EA-1,
  EA-2).
- Signature-verification policy (M3, O12) and validator-key custody.

### 4.3 Assumptions M5 would rest on

1. The device implements its counter and storage as specified. The vendor's claim is unverified
   here and is to be qualified (DG-A1).
2. Assumption A-Ed (Ed25519 conformance, R1) and collision resistance of SHA-256 for `sd` (maths
   §5.10).
3. Witness fault domains are independent (O7, O16, FA-10).
4. Host clocks within change 37's bounds.
5. For availability only: storage that keeps plaintext often enough that anchored-only answers
   are rare. They are Measured as working; how often they occur in a deployment is not measured.

### 4.4 Deployment gates

| Gate | Requirement | Source |
|---|---|---|
| Physical power-loss qualification | the witness and, from M5, the anchor survive `N_pl` cuts per EA-10 | M2 spec §5 (existing) |
| DG-Q | a quarantined or exit-3 witness is not restarted automatically | M2 spec §12.3 (existing) |
| G2 / O7 | four witnesses on four hosts under separate operators; WAN testnet | maths §10 (existing) |
| O16 | axes as independent trust domains | maths §10 (existing) |
| DG-A1 (new) | device qualification: EA-6 rollback cases, VM snapshot restore included, pass on the exact device model and firmware | this document |
| DG-A2 (new) | one anchor fault domain per witness (FA-10); no virtual TPM whose state the restoring actor controls, unless OD-12 admits it | this document |
| DG-A3 (new) | a recorded provisioning ceremony per witness (EA-9), and attestation if FA-6 is in scope | this document |
| DG-A4 (new) | re-enrollment only by an operator, never automatic; old keys retired | this document |
| DG-A5 (new) | a written procedure for two lost anchors in one set | this document |
| DG-A6 (new) | endurance budget (EA-3) monitored | this document |

---

## 5. Open questions for the owner (decisions, not decided here)

- **OD-1. Anchor architecture.** Where do the records live?
  - (a) Every per-key record in device storage, with one write per acknowledged write.
  - (b) A device counter, with authenticated records outside the device (FA-2's equality rule).
    A lying disk then yields lost anchors.
  - (c) An HSM that holds the whole state.
- **OD-2. Anchor faults and quarantine.** Is an uncertain anchor advance a §12.3 quarantine
  reason? Is a failed verification at open a lost anchor (re-enrollment only), or may an operator
  recover it? Which exit statuses apply? The table in EA-8 is a proposal.
- **OD-3. Attestation.** Is FA-6 in M5's scope? If it is: at enrollment only, or also
  periodically? And who verifies: the signers, or the roster act?
- **OD-4. The quarantine marker.** Does the marker move into the anchor device (closing DG-Q
  locally), or does DG-Q stay a deployment gate?
- **OD-5. Parameter values.** `L_max`, `R_min`, `T_soak`, `Y_life`, `k_safety`, `N_s`, `N_pl`, and
  the margin under the 1.5 s exchange deadline.
- **OD-6. The sequence in anchored mode.** Must the database commit and the barrier still precede
  `Sign`, or only AnchorCommit? Does R_power stay a safety obligation for anchored witnesses?
- **OD-7. An anchor clock.** May any rule use a device clock? The proposal is no (FA-9).
- **OD-8. Retiring old keys.** What evidence must re-enrollment produce that `K_{w,g}` can no
  longer sign?
- **OD-9. Two lost anchors in one set.** What is the out-of-band procedure, and who decides?
- **OD-10. Compatibility.** Must the Rust anchored witness match change 36's protocol 3 byte for
  byte, or may receipts change? For example, a receipt could carry the device counter with its
  base.
- **OD-11. Scope of the threat model.** Confirm or amend §4.2.
- **OD-12. Virtual and firmware TPMs.** Are they admissible, and under which restore controls?
- **OD-13. Formal gates before M5 code.** Which of the Open formal items must be done before M5
  starts:
  - G1, a liar with two restored anchored witnesses;
  - the FA-1 refinement;
  - the FA-5 power-loss action;
  - a complete `an_f2_restore`?

---

## 6. External sources named here (unverified here)

None of these is in the repository, and none was fetched. Each is named only to say where a
claim would have to be checked.

- The TCG TPM 2.0 Library Specification: NV counter indices, NV increment, NV write limits and
  rate limiting, the clock and reset counters, and quotes and attestation keys. The specific
  behaviours referred to above (the counter's starting value, endurance, a 64-bit counter) are
  **unverified here**.
- The behaviour of virtual and firmware TPMs under VM snapshot and restore: **unverified here**.
- Literature on rollback-protected state with monotonic counters, for example Memoir (Parno et
  al., 2011), Ariadne (Strackx and Piessens, 2016) and ROTE (Matetic et al., 2017): **unverified
  here**. They are cited only as places where the crash-window problem of FA-2 and FA-5 is
  treated.
- HSM vendor documentation for monotonic counters or stateful keys: **unverified here**.
