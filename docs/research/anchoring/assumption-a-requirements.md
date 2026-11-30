# Assumption A (hardware anchoring): formal and engineering requirements (M5 preparation)

Date: 2026-11-29. Status: **research only; a requirements package**. Nothing in this document is
implemented. Hardware anchoring is milestone M5 (`docs/superpowers/specs/2026-11-28-rust-kernel-design.md`
§6, line 364; M2 spec §2 and §10). O5.1 stays on hold for runtime implementation. Production stays
NO-GO. The owner's direction, as relayed by the controller (no source for it in the repository):
"Assumption A — Hardware anchoring: High — Prepare formal and engineering requirements".

Revision: review fixes of 2026-11-29 (C1, I1 to I4 and the minor items; review in
`.superpowers/sdd/2026-11-29-m2-1-acceptance-closure/assumption-a-review.md`). The first version's
FA-2 was **insufficient** (C1): it let two authenticated records share one counter value. It is
withdrawn and restated in §2.2.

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

Five facts from the code and the model shape the requirements. Each is **Argued** from the code
and the model, by reading the files named (reading is not a measurement).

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
`docs/research/refinement/r1-pure-witness.md`, line 942) and the M2 Rust witness, which is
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
- **G5. The first FA-2 was insufficient (review C1, 2026-11-29).** Its equality rule, used with
  its own fall back, let two authenticated records share a counter value. A restored abandoned
  record then lost a receipted state. §2.2 restates FA-2 and records the alternative as OD-14.
- **G6. The current O5 file anchor violates FA-2a for the `quiet_done` update (re-review N1,
  2026-11-29).**
  - `mark_quiet_done` (runner lines 1560 to 1567) rewrites the anchor document with
    `quiet_done = true` and leaves `counter` unchanged. One counter value therefore carries two
    distinct authenticated documents: before the update and after it.
  - The pinned runner is not changed. FA-2a as restated in 848d53a was therefore false of
    today's code. FA-2a is now a requirement on the M5 anchor only, with an explicit exemption for
    `quiet_done` (§2.2, FA-7).
  - Today's runner is not claimed to meet FA-2 at all: it has no device counter.
  - `seed_required` is not affected: it shrinks only inside `advance` (runner lines 1581 to 1583),
    which takes a counter step.
- **Recording.** G1 to G6, the risks behind them and the proposed decisions are not in
  `.claude/state.json`. The controller owns that file, and this document does not edit it.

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

- *Discharges:* Lemma 4 and `NeverForgets` (D1). **Conditional, Argued here, from D2:** *if* M5
  meets FA-1 to FA-5 and FA-10, which are all Open, then a wipe, a restore, a power-loss rollback
  or corruption of an honest witness's database leaves it up with a cold cache (anchored-only
  answers, D2) or unavailable, never forgetful. Under that condition, database faults stop
  contributing to `B_forgetful`. Other sources of `B_forgetful` remain: an anchor that violates
  FA-1, FA-2 or FA-3 without detection, and whatever OD-6 decides about the database's own
  durability. This is not a statement about the unanchored M2 witness.
- *Model:* `WitnessAnchor.tla` assumes FA-1 as a frame condition (§1.2 item 5). What follows from
  it is Model-checked as in D7. That it is needed is Model-checked (`an_rollback_restore`
  violated, D8). That a given device satisfies it: **Open**. Proposed model: a refinement of
  `anch` by a device counter plus records outside the device, with crash, power-loss and restore
  actions, checked to preserve `NeverForgets` under the refinement mapping (G2). Not written.

**FA-2. Freshness: the anchor state acted on is the newest committed one (restated after
review C1).**

FA-2 applies only to designs that keep the records outside the device: OD-1(b). If the device
holds every record (OD-1(a) or (c)), FA-2 reduces to FA-1.

*Why the first version was insufficient (C1).* The version of 887afb4 accepted a record iff it
was authenticated and `α.n = N_w`. It also allowed a fall back from a record at `N_w + 1` to the
retained record at `N_w`. Together these let two distinct authenticated records share one value:
1. An abandoned record `β` is written at `N_w + 1`, and the device step never commits.
2. After the fall back, the next advance writes `γ` at `N_w + 1`, commits it, and emits evidence
   for `γ`.
3. Anyone who kept `β` (a backup or snapshot holder, in scope per §4.1) puts it back. It is
   authenticated and its value equals `N_w`, so it is accepted, and the receipted `γ` is lost.

That is an FA-1 violation. The version also relied on a write order (records first, then the
device step) that it never stated. A rule of the form "the fall back consumes a fresh value" does
not repair this when records are written before the device step. A record written and then lost
by the witness's own storage, but kept by a snapshot holder, is invisible to the witness, and the
witness cannot know that its value is already used.

*Restated requirement, on the M5 anchor.* FA-2 consists of FA-2a and FA-2b and needs both. It is
a requirement on the M5 anchor. It is not a property of today's runner (G6).

- **FA-2a (no reuse of a value, `quiet_done` exempt).** Write `r↓` for a record without its
  `quiet_done` field. For all authenticated records `r₁`, `r₂` ever produced under `(w, g)`:
  - `r₁.n = r₂.n ⟹ r₁↓ = r₂↓`; and
  - if they also differ in `quiet_done`, the one with `quiet_done = false` was produced first.

  The exemption holds only under the conditions of FA-7. A design may instead give the
  `quiet_done` update a device step of its own. That meets FA-2a without the exemption and is
  equally acceptable.
- **FA-2b (acceptance).** `w` acts on a stored record `α` only if `α` is authenticated under a key
  bound to `(w, g)` (FA-3) and `α.n = N_w`. Any other case, including "no authenticated record
  with `n = N_w`", is a lost anchor (FA-5). There is **no fall back** to a record with
  `n < N_w`. The reason: an actor who controls the record store can withhold the record at
  `N_w`, for which evidence may already exist, and present the previous one.

*A sufficient write discipline for FA-2a (Argued here):*
1. The device step comes first. The device counter moves from `N` to `N + 1`, and the step is
   committed before any record carries `N + 1`.
2. A record at value `n` is written only by the process that itself moved the device to `n`,
   before that process ends. It may rewrite the identical record (a retry). It never writes
   different content at `n`, with one exception: it may set `quiet_done` from false to true
   (FA-7).
3. After any restart, the next write first takes a fresh value from the device.
4. Evidence is signed only after the record at `n` is durable (FA-4 for the record store).

Only `w` can produce authenticated records. A host that misuses the key is in `B_Byzantine`.
Under that condition, an M5 anchor that follows this discipline would meet FA-2a by
construction (Argued here, not checked: no implementation or model exists).

*The cost (Argued here).* A crash or power loss between the device step and the durable record
write leaves `N_w` without a matching record. That is a lost anchor, so every crash in that window
means a re-enrollment. How often this would happen is unmeasured: **Open**, EA-10.

*Alternative, which would replace FA-2a (OD-14).* The device step commits the record's digest
together with the value, as `(n, H(α))` in one atomic device operation. FA-2b then accepts `α` iff
`(α.n, H(α))` equals what the device holds. Two records may then share `n`, but at most one
matches the device. This permits a fall back while the device still holds the previous
`(n, H)`, so a crash in the window costs nothing. It needs a device that commits a value and a
digest atomically across power loss. Whether TPM 2.0 NV indices or an HSM offer that is
**unverified here**.

- *Discharges:* extends FA-1 from the counter to the records. It makes precise the clause of the O5
  acceptance criterion (maths §10, row O5, line 1464), "nor a counter not bound to the state".
- *Model:* none. **Open.** Model needed: a TLA+ scenario with:
  - the device counter, or the `(n, H)` pair for OD-14;
  - a record store from which an adversary can keep copies and restore them;
  - crash and power loss between the device step and the record write;
  - the stale-record replay of C1.

  The property is `NeverForgets` under the refinement of FA-1. The first version's rule (equality
  plus fall back) must be violated as a negative control. Testnet: the file is the whole anchor.
  `_check` enforces internal consistency (each record's `c` in `1..counter`, all distinct),
  Measured by `test_an_anchor_whose_records_disagree_with_its_counter_is_refused`. Freshness
  against an independent counter: **Open**.

**FA-3. Binding of counter and records to the witness identity, generation and key
(no clones).**
(a) At most one anchor exists per `(w, g)`.
(b) `K_{w,g}` signs evidence only in a process that holds that anchor: for every
`Rcpt_w(k, x, t)` signed under `K_{w,g}` there is an `AnchorCommit` of that one anchor as in FA-4.
Candidate mechanisms: the key is generated in the device, or sealed to it, or the device's
authenticator key is the signing key (OD-1). That a TPM or HSM supports any of these for Ed25519
or another scheme the protocol accepts is **unverified here**.
(c) An anchor of another `(w', g')` is refused.
(d) A lost anchor is never recreated under the same `g`. Recovery is re-enrollment under `g + 1`
with a new key, as change 36 does today. Whether an operator may instead recover a failed
verification is OD-2, and FA-3(d) does not decide it. It only excludes recreating the anchor
under the same `g`.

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
commit and the barrier must still precede `Sign` once the anchor is the authority is OD-6. Under
OD-1(b) the record-store write is part of AnchorCommit (FA-2's write discipline, step 4).

- *Discharges:* Lemma 4's premise, "the anchor is advanced before the receipt".
- *Conditional on OD-6, Argued here, not decided:* if the owner rules that only AnchorCommit must
  precede `Sign`, and M5 meets FA-1 to FA-5 and FA-10 (all Open), then a database commit that is
  lost or rolled back costs plaintext (a cold cache), not safety. R_power of the database would
  then be an availability obligation, not a safety one. If OD-6 keeps the row commit and the
  barrier before `Sign`, R_power stays a safety obligation as it is now (M2 spec §5).
- *Model:* `Deliver` performs `Put` and the receipt in one step, so the order is an abstraction
  whose correspondence to the code is Argued. Testnet: Measured by unit tests
  (`test_a_crash_before_the_anchor_drops_the_intent`,
  `test_a_crash_after_the_anchor_completes_the_write`). A SIGKILL between intent, anchor and row
  is not tested (`.claude/state.json` line 133, item 6). Rust: **Open**.

**FA-5. Behaviour across crash and power loss: never below a receipted state.**
Consider a crash or a power loss at any point of an advance from `α` to `α'`. After the restart,
`w` either:
- acts on a state `⪰` every state for which it emitted evidence, which is `α` or `α'` and never a
  mixture; or
- acts on no state, because the anchor is lost and `w` refuses to start.

If `w` acts on `α`, no evidence for `α'` was emitted (FA-4). A success return from the device must
mean that the advance survives power loss.

Which of the two outcomes a cut gives depends on the design:
- Under FA-2a's write discipline, a cut between the device step and the durable record is always a
  lost anchor.
- Under OD-14, the outcome is `α` or `α'`.

A lost anchor costs availability, never safety. What follows it (re-enrollment, as change 36
does, or operator recovery) is OD-2.

- *Discharges:* conditional, Argued here: if M5 meets FA-1 to FA-5 (all Open), the §6.6
  `B`-target shock ("a silent loss of acknowledged state, for example correlated power loss under
  a lying `fsync`") becomes an unavailability event, either a cold cache or a lost anchor. A lost
  anchor is unavailable until it is recovered. Two lost anchors in one set cannot be seeded (maths
  §5.10, Costs), so a correlated power loss that loses two anchors stops those keys until an
  out-of-band decision (OD-9).
- *Evidence:* that a device's success return survives power loss can only be shown on the
  hardware. EA-10's physical power-loss runs are its only evidence. Vendor claims are
  **unverified here**.
- *Model:* no witness model has a power-loss action: **Open**. The FA-2 scenario above would
  supply one. The re-enrollment states are not in the §6.6 chain: **Open**. For the testnet file
  anchor, atomic rename under an honest `fsync` is Argued; its behaviour under power loss is not
  Measured.

**FA-6. Attestation of code identity and of the key–anchor binding.**
Before the roster act admits `K_{w,g}` as an anchored (protocol 3) witness, there is evidence
rooted in the anchor device that:
(a) `K_{w,g}` is held by, or sealed to, the device;
(b) it is usable only by a measured, approved build of the anchored witness;
(c) it is bound to the anchor of FA-3.
Verification happens at enrollment at least. Whether it is repeated is part of OD-3. That a TPM
or HSM can produce such evidence, for example a quote over a measured boot or a key-creation
certificate, is **unverified here**.

- *Discharges:* not a reduction of `B_Byzantine`: a compromised approved host is still a liar.
  It makes "anchored" checkable (G4), so a witness that runs unanchored, or with a file anchor,
  cannot be counted as anchored. That bounds the undetected entries into `B_forgetful` from
  misconfiguration. Argued here.
- *Model:* none. It needs a protocol model of enrollment (a tool such as Tamarin or ProVerif;
  neither is in the repository). **Open**. Whether FA-6 is in M5 at all is OD-3.

**FA-7. Monotone auxiliary fields.**
`id`, `g` and `origin` never change. `seed_required` only shrinks, and only by a seed or a write
of that key. `quiet_done` moves only from false to true, and only after a whole quiet period on
the witness's elapsed-time clock (change 37). These fields are covered by FA-1's order `⪯`. An
early true is not safe.

*The `quiet_done` exemption from FA-2a.* A design that writes `quiet_done` without a device step
must meet all three of these conditions:
- (i) `quiet_done` is the only field written without a device step;
- (ii) it moves only from false to true;
- (iii) its only effect is restrictive while it is false: the witness refuses `SEED_CHALLENGE` and
  `SEED` for one whole quiet period from its process start, and nothing else depends on it.

*Why a stale `quiet_done = false` copy is then safe (Argued here, from the runner).*
- In the runner, `quiet.active()` gates only `SEED_CHALLENGE` and `SEED` (runner line 1974).
  `QuietPeriod.active` (lines 1601 to 1610) restarts the whole period at each process start while
  `quiet_done` is false.
- By FA-2b, a copy at `n = N_w` that differs from the current record differs only in `quiet_done`.
  Any seed or write since the copy was taken moved the counter, so the copy would be refused.
- Restoring it therefore only makes the witness refuse seeds for one more whole quiet period. That
  is the direction `SPREAD < QUIET` (maths §5.10a) tolerates: it delays seeding and gives no
  evidence earlier.
- A `true` copy at a value where the current record is `false` cannot exist, because only `w`
  produces records and it sets `true` only after the period has run.

M5 must keep condition (iii). If a later change lets `quiet_done` affect anything else, the
exemption lapses and the update needs a device step.

- *Discharges:* the quiet period of maths §5.10a (D4) and the "silent until seeded" rule of D3.
- *Model:* the quiet period is modelled as removing old receipts at `Replace`. The field itself is
  not modelled: Argued. Testnet: Measured (`_check`; `test_a_reenrolled_anchor_needs_each_listed_key_seeded_once`;
  `test_p5_round_deadline.py`).

**FA-8. Counter range.**
`N_w` never wraps or saturates within the witness's service life (EA-3). On exhaustion `w`
refuses all evidence and is re-enrolled. The width of a TPM NV counter (64 bits is commonly
stated) is **unverified here**. Status: **Open** (the testnet counter is an unbounded Python
integer).

**FA-9. No safety dependence on an anchor clock.**
No safety property may rely on a clock inside the anchor device unless a model includes that
clock with its rate error and reset behaviour. Whether a given device has a clock at all, and
what its rate error and reset behaviour are, is **unverified here**. Round deadlines, decision windows and the quiet
period stay on the clocks change 37 fixed. Status: Argued (the current code reads no anchor
clock); any later use is **Open**.

**FA-10. Independent anchor fault domains.**
No device, HSM partition, hypervisor or storage holding anchor state serves two witnesses of one
set. A single fault, rollback or compromise of one domain then affects at most one witness.

- *Discharges:* `|B_eff| ≤ 1` against a correlated anchor fault. In the §6.6 model a `B`-target
  shock on a 2-member class takes `|B_eff|` from 0 to 2 in one event. That is true by the
  definition of a class shock in that model, not a result about devices. An anchor domain shared
  by two witnesses would be such a class.
- *Model:* `verification/availability_ctmc.py` can express anchor domains as storage classes.
  No anchor-specific run exists: **Open**. Deployment side: DG-A2.

### 2.3 Summary

| Req | What it states | Discharges | Model | Status |
|---|---|---|---|---|
| FA-1 | anchor never goes back under in-scope faults | Lemma 4, `NeverForgets`; database faults out of `B_forgetful` only if FA-1 to FA-5 and FA-10 hold (Argued here) | `WitnessAnchor.tla` (assumed); `an_rollback_restore` | consequences Model-checked (D7); necessity Model-checked (D8); device **Open** |
| FA-2 | (M5 anchor only) FA-2a: no two distinct authenticated records share a value, `quiet_done` exempt under FA-7; FA-2b: accept only `n = N_w`, no fall back; alternative OD-14 | FA-1 for the records | none (stale-record replay scenario needed) | **Open**; write discipline Argued here; the first version was insufficient (C1); today's file anchor violates the unexempted rule (G6) |
| FA-3 | one anchor per `(w, g)`; key usable only with it | generation pinning, seeding | generations modelled, clones not | (c), (d) Measured; (a), (b) **Open** |
| FA-4 | anchor commit before signed evidence | Lemma 4's premise; R_power's status depends on OD-6 | atomic step in the model | Argued (model); Measured (unit, testnet); Rust **Open** |
| FA-5 | crash or power loss: a state `⪰` every receipted one, or a lost anchor | `B`-target shock becomes unavailability if FA-1 to FA-5 hold (Argued here) | none | **Open**; hardware evidence only from EA-10 |
| FA-6 | attested key–anchor–code binding at enrollment | makes "anchored" checkable | none (protocol model needed) | **Open**; scope is OD-3 |
| FA-7 | auxiliary fields monotone; conditions of the `quiet_done` exemption | quiet period, seeding | partly | Measured (testnet); Argued (model); exemption Argued here |
| FA-8 | counter never wraps | FA-1 over service life | none | **Open** |
| FA-9 | no safety use of an anchor clock | change 37 bounds unchanged | `WitnessRecoveryTime.tla` has no anchor clock | Argued |
| FA-10 | one witness per anchor fault domain | `|B_eff| ≤ 1` against correlated anchor faults | `availability_ctmc.py` (expressible) | **Open** |

Formal work that would close the Open items (none started):
- the refinement model under FA-1;
- the stale-record replay scenario of FA-2, with the first version's rule as its negative
  control;
- a configuration with one liar and two restored anchored witnesses (G1);
- a power-loss action (FA-5);
- a complete run of `an_f2_restore`, which is now bounded (69,634,978 distinct states, not
  complete);
- re-enrollment states in the §6.6 chain.

---

## 3. Engineering requirements: acceptance criteria for M5

### 3.1 Parameters (values are owner decisions, OD-5)

| Symbol | Meaning |
|---|---|
| `L_adv` | latency of one anchor advance (call to success return) on the target device |
| `L_max` | bound on the p99 of `L_adv` |
| `L_op` | latency of one signed witness operation, anchored |
| `R_min` | sustained anchored writes per second per witness that M5 must support (s⁻¹) |
| `T_soak` | duration of the throughput run |
| `m_dev` | device operations per acknowledged write under the OD-1 architecture: NV writes for (a), counter increments (plus any NV write) for (b), HSM state updates for (c) |
| `E_dev` | endurance of the device in the operations `m_dev` counts (vendor figure, unverified here, or measured) |
| `Y_life` | service life of one enrollment, in seconds |
| `k_safety` | endurance margin factor |
| `N_s` | samples per latency arm |
| `N_pl` | physical power-loss cycles |
| `P_lost` | the largest admissible fraction of EA-10 cuts that end in a lost anchor |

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
- When saturated, it introduces no new wire reply. An ADVANCE whose anchor step failed gets
  `storage_error`. An ADVANCE still waiting at the client's deadline ends in silence. A QUERY
  ends in silence (H16). No receipt is ever sent without an `AnchorCommit`.

**EA-3. Endurance and counter range.**
- Accept iff `R_min [s⁻¹] · m_dev · Y_life [s] · k_safety ≤ E_dev`, and FA-8 holds for
  `R_min · Y_life · k_safety` advances.
- The witness writes its counter value to stderr at start, and again each time the counter
  crosses a tenth of the budget, so an operator can track it. That channel is a proposal. Putting
  the value in receipts is left to OD-10. Device endurance and rate limits for NV writes or counter increments are vendor
properties, unverified here (state.json line 133: "unmeasured here").

**EA-4. Anchor unavailable at start.**
- The witness refuses to start, with a non-zero exit status and a message that names the anchor.
  The status value is fixed by OD-2, so the test asserts the value OD-2 fixes.
- It never falls back to unanchored mode or to protocol 2.
- A planted downgrade is detected (EA-11).

**EA-5. Anchor error or timeout during an advance.**
- No evidence is emitted for that request.
- The outcome is classified as either *known not applied* (the device reports no change) or
  *uncertain*.
- An uncertain outcome is resolved only by FA-2b at the next open. Until then the witness emits no
  evidence for any key (proposal; the classification is OD-2).
- Under OD-1(b) with FA-2a, that open has two outcomes:
  - the device did not step, so the record at `N_w` still matches and the witness resumes;
  - the device stepped (`N_w = n + 1`) with no durable record, which is a lost anchor.

  An operator cannot turn the second outcome into a recovery by removing a marker. Operator
  recovery of an uncertain step can apply only under OD-1(a), (c) or OD-14.

**EA-6. Anchor rollback (planted, on the target device).** Each restore case has one expected
outcome. Every case shares one check: an external log keeps every piece of evidence the witness
emitted before the restore, and after the restore, for every key, every piece of evidence it
emits names a state `⪰` the newest logged state.

| Restore case | Expected outcome | Consistent with |
|---|---|---|
| the database only, or a wipe of it | the witness starts and stays up with a cold cache. Rows that disagree with the anchor are dropped, and it answers anchored-only. The `AnchoredResidualTest` outcomes hold: the stale copy does not start | FA-1, D2, change 36 |
| the record store outside the device (OD-1(b) only) | refused at open (FA-2b), handled as a lost anchor (OD-2) | FA-2 |
| the whole host or VM image, with the device's state outside the image (a discrete TPM or an HSM) | as the record-store case under OD-1(b), and as the database case under OD-1(a) or (c) | FA-1, FA-2 |
| the whole host or VM image, where the device's state is in the image or in hypervisor storage (some virtual TPMs; that this is how they store it is **unverified here**) | the device does not meet A against this actor: it is not admissible (DG-A2) unless OD-12 admits it with stated restore controls | DG-A2, OD-12 |

"Shown impossible" from the first version is replaced as follows. A restore case counts as not
applicable on a device only when the test has tried it with that platform's documented operator
tools, and the evidence records the commands and the errors they gave. The unanchored and
file-anchor arms must reproduce the residuals, as `UnanchoredControlTest` and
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
| advance uncertain (error or timeout after the request reached the device) | `Quarantined(AnchorUncertain)` for the life of the process; marker; exit 3 on restart until an operator acts. After the operator acts, the next open applies FA-2b. Under OD-1(b) with FA-2a it either resumes (the device did not step) or finds a lost anchor (the device stepped with no record), whatever the marker says (EA-5) | the analogue of a `COMMIT` that returns an error, already a quarantine reason |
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
  - *Conditional:* if M5 meets FA-1 to FA-5 and FA-10, which are all Open, and OD-6 does not keep
    the database's durability as a safety obligation, then a database storage fault would no
    longer make an anchored witness forgetful, even if DG-Q failed. The restarted witness
    reconciles against the anchor and drops rows that disagree. The safety role of DG-Q, the
    `q_leak` edge `Q → B` of §6.6, would then shrink to faults in the anchor's own state. This
    does not apply to the unanchored M2 witness, for which DG-Q stands as M2 spec §12.3 states it.
  - A copy of the quarantine marker could also be kept in the anchor device. That would narrow
    the gap that DG-Q covers, but it does not close it:
    - a device write can fail as well (EA-8's "advance uncertain" row is that case);
    - the device sits in the witness's host fault domain;
    - M2 spec §12.3 says a local flag is not proof of recovery and makes no claim that it
      enforces restart authorization.

    DG-Q stays a deployment gate (OD-4). That a device can hold such a marker is **unverified
    here**.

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
- **Decommission.** The anchor and key are destroyed. The test attempts to sign with the retired
  key through the device interface, and to start the witness under the retired `(w, g)`, and
  records that both fail. If the key was ever outside the device, its destruction cannot be
  tested. The evidence then says so, and the claim is Argued only.
- **Two lost anchors in one set.** A written out-of-band procedure is required (OD-9). Today the
  keys wait.

**EA-10. Crash and power-loss matrix.**
- SIGKILL at every boundary of intent, AnchorCommit, row, barrier and Sign. This closes "witness
  crashes between intent, anchor and row are unit-tested, not SIGKILL-tested"
  (`.claude/state.json` line 133).
- Physical power loss on the target hardware with the device in place, `N_pl` cycles.
- Accept iff all of the following hold:
  - after every cut, no evidence was emitted for a state the restarted witness does not hold or
    exceed (FA-5);
  - every cut ends in a valid state or in a lost anchor;
  - the fraction of cuts ending in a lost anchor is at most `P_lost`;
  - no SIGKILL cut outside the window between the device step and the durable record ends in a
    lost anchor.

  The lost anchors are reported per boundary. A witness that loses its anchor on every cut does
  not pass. Each lost anchor needs a re-enrollment, and two in one set stop keys (OD-9).

**EA-11. Planted faults (each caught by an aimed test):**
1. signing before AnchorCommit;
2. FA-2b's check skipped (an `n < N_w` record accepted), a fall back to the previous record, or
   a record rewritten with different content at a value already used (FA-2a; the C1 replay).
   The same test also restores a copy at the current value with `quiet_done = false` after the
   flag was set. It checks that the witness:
   - refuses `SEED_CHALLENGE` and `SEED` for one whole quiet period from its process start;
   - emits no evidence below the externally logged states;
   - records `quiet_done` again afterwards.

   A planted variant in which a stale `quiet_done` affects anything else must be caught;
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
| Physical power-loss qualification | the witness's store survives physical power loss | M2 spec §5 (existing) |
| DG-Q | a quarantined or exit-3 witness is not restarted automatically | M2 spec §12.3 (existing) |
| G2 / O7 | four witnesses on four hosts under separate operators; WAN testnet | maths §10 (existing) |
| O16 | axes as independent trust domains | maths §10 (existing) |
| DG-A1 (new) | device qualification: EA-6 rollback cases, VM snapshot restore included, pass on the exact device model and firmware | this document |
| DG-A2 (new) | one anchor fault domain per witness (FA-10); no virtual TPM whose state the restoring actor controls, unless OD-12 admits it | this document |
| DG-A3 (new) | a recorded provisioning ceremony per witness (EA-9), and attestation if FA-6 is in scope | this document |
| DG-A4 (new) | re-enrollment only by an operator, never automatic; old keys retired | this document |
| DG-A5 (new) | a written procedure for two lost anchors in one set | this document |
| DG-A6 (new) | endurance budget (EA-3) monitored | this document |
| DG-A7 (new) | the power-loss gate extended to the anchor device: `N_pl` cuts per EA-10 with the device in place | this document |

---

## 5. Open questions for the owner (decisions, not decided here)

- **OD-1. Anchor architecture.** Where do the records live?
  - (a) Every per-key record in device storage, with one write per acknowledged write.
  - (b) A device counter, with authenticated records outside the device (FA-2a and FA-2b, or the
    OD-14 alternative). A lying disk then yields lost anchors, and so does every crash between
    the device step and the record write under FA-2a's discipline.
  - (c) An HSM that holds the whole state.
- **OD-2. Anchor faults and quarantine.** Is an uncertain anchor advance a §12.3 quarantine
  reason? Is a failed verification at open a lost anchor (re-enrollment only), or may an operator
  recover it? Which exit statuses apply? The table in EA-8 is a proposal.
- **OD-3. Attestation.** Is FA-6 in M5's scope? If it is: at enrollment only, or also
  periodically? And who verifies: the signers, or the roster act?
- **OD-4. The quarantine marker.** Should a copy of the marker also be kept in the anchor device?
  That would narrow DG-Q's gap without closing it (EA-8). DG-Q stays a deployment gate either
  way, unless the owner rules otherwise.
- **OD-5. Parameter values.** `L_max`, `R_min`, `T_soak`, `Y_life`, `k_safety`, `N_s`, `N_pl`, `P_lost`, and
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
  - the FA-2 stale-record replay scenario;
  - the FA-5 power-loss action;
  - a complete `an_f2_restore`?
- **OD-14. Record binding under OD-1(b).** Which binding applies?
  - FA-2a's write discipline: no value is reused and there is no fall back, so every crash in the
    window is a lost anchor.
  - A device-held `(n, H(record))` committed atomically, which allows a fall back but needs a
    device capability that is unverified here.
  - Something else.

  Until the owner decides, FA-2 is stated with FA-2a. The first version's rule is withdrawn as
  insufficient (C1).

---

## 6. External sources named here (unverified here)

None of these is in the repository, and none was fetched. Each is named only to say where a
claim would have to be checked.

- The TCG TPM 2.0 Library Specification. The behaviours this document assumes or asks about are
  all **unverified here**:
  - the NV counter's width (FA-8) and starting value (EA-9);
  - NV write and increment endurance and rate limits (EA-3);
  - whether a counter step and a data write can be committed atomically (OD-14);
  - key creation in or sealing to the TPM (FA-3(b));
  - quotes and attestation keys (FA-6);
  - the TPM clock and its reset counters (FA-9);
  - a marker held in NV (OD-4).
- How virtual and firmware TPMs store their state and behave under VM snapshot and restore:
  **unverified here** (EA-6, DG-A2, OD-12).
- Literature on rollback protection: Memoir (Parno et al., 2011), Ariadne (Strackx and Piessens,
  2016) and ROTE (Matetic et al., 2017). These were **not read**. They are named from memory as
  related work only. Nothing in this document relies on what they contain, and whether any of
  them treats the crash window of FA-2 and FA-5 is **unverified here**.
- HSM vendor documentation for monotonic counters or stateful keys: **unverified here**.
