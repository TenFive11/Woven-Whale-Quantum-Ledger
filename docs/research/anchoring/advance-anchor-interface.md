# AdvanceAnchor: the compare-and-advance anchor interface (Assumption A, track A-IF)

Date: 2026-11-30. Status: **a specification; research only.** Nothing here is runtime or kernel
code, and no hardware is selected. Every property of a backing device below is a **requirement,
not a demonstrated capability**. Simulator results are labelled **Model-checked within bounds
(simulator, exhaustive over the stated schedules)**: they say nothing about a device, about the
pinned reference or about the Rust witness. **OD-14 is not closed by this document** (§11).
Production stays NO-GO; O5.1 stays on HOLD.

Revision: fix wave of 2026-11-30, after the independent review
`.superpowers/sdd/2026-11-30-phase3/a-if-review.md` (CHANGES REQUIRED: I1 to I4 and M1 to M4; no
inconsistency found in the owner's semantics). The fix-wave brief, relayed by the coordinator, ruled
two points. They are now recorded in `.claude/state.json` as the decision "Assumption A controller
rulings" (controller rulings under the owner's standing authorization; the owner may overrule):
- I3: quarantine is absorbing for the process, and a restart after quarantine needs an
  operator-authorized restart (DG-Q);
- I4: the caller durably journals `α_next` before it calls `AdvanceAnchor`.

Both are applied in §4.1, §4.2 and §8.

Fix round 2 (scoped re-review `a-if-fix1-rereview.md`, N1 to N4) changes four things:
- the reconciliation grant behind S2' is computed by the monitor, not by the client, with controls (k1) to
  (k3);
- S6 has its own rule, with control (l);
- the DR-8 row is reconciled with §9;
- the protection of S5 is credited to P0 alone.

The fix wave (round 1) adds:
- properties S2', S6 and S7, and the copy clause of S5;
- controls (c'), (g), (h), (i) and (j);
- the reconciliation decision table;
- identical-retry semantics;
- a finding about control (e) (§9).

Sources, in order of authority:

1. The owner's ruling, item (4) of the decision "Phase 3 binding decisions" in `.claude/state.json`:
   the abstract `AdvanceAnchor(A_expected, A_next)` contract over `A = (g, c, R)` is accepted, with
   the outcomes `Committed`, `Rejected`, `Uncertain` (quarantine required) and `Unavailable` (no
   signing); an uncertain outcome is never converted into success; defining the interface does not
   close OD-14; the hardware adapter, non-rollback qualification and deployment evidence stay
   outstanding.
2. The earlier decision "Post-merge reconciliation and owner rulings (2026-11-30)": item (8), the
   interface over `A_w = (g_w, c_w, R_w)` with "a simulator and crash-cut tests before any hardware
   binding"; item (2), the quarantine rule (StorageUncertain ⟹ Quarantine; Quarantine ⟹
   ¬NewEvidenceAuthorization; irreversible for the process; a rejected transaction whose lack of
   effect is established does not quarantine); item (3), DG-Q.
3. `docs/research/anchoring/assumption-a-requirements.md` (REQ below): FA-1 to FA-10, EA-1 to
   EA-14, and the repository's fourteen open owner decisions OD-1 to OD-14 (REQ §5).
4. The scout report `.superpowers/sdd/2026-11-30-phase3/scout/assumption-a.md` and its critic
   `assumption-a.critic.md` (workspace files, not tracked). Where they disagree, the critic's
   corrections are applied: P3 is wider than the scout stated (C2), the writer inventory covers
   more than ADVANCE (C3), and `verification/refinement/s_q.py` is the nearest prior art (O1).
5. The O5 design, `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md`.
6. Data only, not canonical and not ingested: the owner-supplied
   `docs/research/external/2026-11-30-four-deliverables-v2/original/02_Assumption_A_OD_decisions.md`
   (EXT-02 below). Its anchor is a seven-field tuple; the owner's ruling is `A = (g, c, R)`. §10
   reconciles them. Its own OD-1 to OD-14 are a different list from REQ's.

The pinned reference `verification/run_p5_multiheight_testnet.py` (sha256 `7fa457b6…eb9d`) is read
and loaded read-only by the tests; it is never edited. Its known limitation (b) in
`.claude/state.json` `open_risks`, two `WitnessAnchor` handles on one file that both advance to
counter 1 (its lines 1569 to 1588), is the gap this interface closes, and negative control (a)
reproduces it (§9).

---

## 1. Scope

The interface is the trusted operation that Assumption A's anchor must offer to a witness process:
one atomic compare-and-advance over a small fixed-size value, plus the read that reconciliation
needs. It states:

- what the value is (§2) and what a valid advance is (§3);
- what each outcome means and what the caller must then do (§4);
- what concurrency and crash behaviour it must have (§5, §6);
- what a backing device must therefore provide (§7);
- how a caller is written against it (§8);
- what was checked, and how (§9).

It does not choose an architecture (REQ OD-1), does not decide where per-key records live, and does
not decide any of REQ's OD-1 to OD-14 (§11).

## 2. Types

| Name | Type | Meaning |
|---|---|---|
| `w` | witness identity | fixed per anchor cell; not a field of `A` but bound into `R` |
| `g` | integer, `g ≥ 1` | the generation (one enrolment, one signing key, REQ FA-3) |
| `c` | integer, `0 ≤ c ≤ C_max` | the advance counter of this generation; `C_max` is FA-8's range |
| `R` | 256-bit root | the commitment to the witness's whole authenticated state at `(w, g, c)` |
| `A` | `(g, c, R)` | the anchor value: the only thing the device compares and stores |
| `α` | the state | REQ §2.1's `(origin, seed_required, quiet_done, rec)`, with `rec : key → (c_k, h, seq, sd)` |
| `Outcome` | `Committed` \| `Rejected(reason)` \| `Uncertain` \| `Unavailable` | §4; `reason ∈ {Mismatch, NotSuccessor}` |

**The root.** `R = SHA-256("woven.anchor.root.v1|" ‖ canonical([w, g, c, α]))`, with the canonical
JSON already used for the state digest `sd` (RUN:1426-1430). Binding `w`, `g` and `c` into `R`
makes a state of another witness, generation or counter fail the compare by itself (FA-3(c)). `R`
commits to the whole of `α`, every key's record and the auxiliary fields, not only the key last
written (EXT-02 asks the same: "The root must bind the complete map"). A Merkle-style root, which
would allow per-key proofs, is a permitted refinement and is deferred (§10, row `M`).

**Operations of one anchor cell** (one cell per `(w, g)`; FA-3(a)):

| Operation | Result | Notes |
|---|---|---|
| `Provision(w, g, A_0)` | `Created` or `Exists` | create-once, never over an existing cell (FA-3(d), EA-9); `A_0 = (g, 0, Root(w, g, 0, α_0))`. Outside the ruling's text; named here because `g` changes only through it |
| `ReadAnchor(nonce)` | `A_current` with a proof bound to `nonce` and `w`, or `Unavailable` | needed for reconciliation (§4, §8). Outside the ruling's text; linearizable with `AdvanceAnchor` (§5) |
| `AdvanceAnchor(A_expected, A_next)` | an `Outcome` | the owner's contract; §3 and §4 |

`Provision` and `ReadAnchor` are additions this specification needs. They are recorded as
specification choice SC-3 for the owner (§12).

## 3. Preconditions and the order on anchors

**The order.** `A ⪯ A'` iff `g = g'` and (`c < c'` or `A = A'`). Two anchors with equal `g` and `c`
and different `R` are incomparable: that is a fork. Anchors of different generations are
incomparable: a generation change is a new cell (P2), never an advance.

**Checked by the device (or a trusted adapter), on every call:**

- **P1, compare.** `A_current = A_expected`, on all three fields.
- **P2, same generation.** `g_next = g_expected`.
  *Why.* `g` names the enrolment, and one anchor exists per `(w, g)` (FA-3(a)). A lost anchor is never
  recreated under the same `g`; recovery is re-enrolment under `g + 1` with a new key (FA-3(d)), a
  `Provision` of a new cell. If an advance could change `g`, a caller could restart `c` under a new
  generation through the trusted boundary, which is a reset of history (EXT-02 says the same: "A
  generation change is a separate certified transition, not permission to reset history"). Keeping
  `g` constant inside the cell leaves generation changes to the roster act and OD-8.
- **P3, counter plus one.** `c_next = c_expected + 1`.
  *Why strictly increasing.* With P1, a strictly increasing `c` makes the committed anchors one
  chain `A_0 ≺ A_1 ≺ …` and lets no counter value name two committed roots. That excludes the
  same-counter rewrite of today's `mark_quiet_done` (REQ G6) at the boundary.
  *Why exactly one, not any larger value.* The ruling requires monotonicity, and `+1` implies it.
  Exactly one adds three things:
  - the counter range used equals the number of commits, so FA-8 and EA-3's budget are computable;
  - a gap in a durable history is itself evidence of a fault;
  - it is what the pinned runner does (`counter + 1`, RUN:1579), so the `c` values signed into
    protocol-3 receipts (RUN:1764-1766) do not change for record writes (OD-10).

  Nothing in the safety argument needs gaps. Recorded as SC-2 (§12).
- **P4, well-formed root.** `R_next` is 256 bits and `R_next ≠ R_expected`. The second part already
  follows from binding `c` into `R`, under collision resistance.
- **Range.** `c_expected < C_max`. At `C_max` no successor exists. Every advance is then
  `Rejected(NotSuccessor)`, and the witness is re-enrolled (FA-8).

**Checked by the caller, before the call** (the device sees only `R` and cannot check them):

- **P0, an expectation from the cell.** `A_expected` is an anchor the caller obtained from the cell:
  the `A_next` of its own `Committed` call, or the result of a `ReadAnchor`. It is never a guess.
  *Why.* The cell only moves forward (S4, S6), so an expectation that came from the cell and is now
  stale can never become current again. A `Rejected` request, or any copy of it still in flight, can
  therefore never be applied later. A guessed expectation lacks that protection: it may be ahead of
  the cell. The simulator found this with control (e) once duplicates were modelled (§9). A copy of
  a request that was `Rejected` because its guessed expectation was ahead landed later and changed
  the cell.

- **P5, `R` bound to the state root.**
  - `R_expected = Root(w, g, c_expected, α_expected)` for the state `α_expected` the caller holds
    and has opened against the anchor.
  - `R_next = Root(w, g, c_next, α_next)`.
- **P6, a valid successor state.**
  - In REQ's order (REQ §2.1), `α_expected ⪯ α_next`.
  - Exactly one change: one key's record moves strictly ahead, with `h` and `seq` each no lower and
    not both equal (RUN:1576), `c_k = c_next`, and the key leaves `seed_required`.
  - If `quiet_done` is inside `R` (§10), the other permitted change is `quiet_done` from false to
    true, with nothing else changed.
  - An equal `(h, seq)` is never an advance: it is a replay, answered from the anchored record or
    refused (O5 design, "Decisions").

A host that commits an `R` violating P5 or P6 misuses the witness key and is counted in
`B_Byzantine` (REQ:235). Enforcing P6 inside the trusted boundary is possible only where the device
runs logic (OD-1(c)). Whether any device can do so is **unverified here**.

**Monotonicity, stated once.** Every `Committed` moves the cell strictly up in `⪯`: same `g`, `c`
plus one. Nothing else changes the cell (§4, S4 and S5 in §9).

## 4. Outcomes and the caller's obligations

Each call that returns has exactly one outcome. A caller that crashes before the outcome arrives has
none; §6 covers that.

| Outcome | Meaning at the device | Cell afterwards | The caller must |
|---|---|---|---|
| `Committed` | P1 to P4 held, and the cell is now `A_next`, **durably**: it survives power loss, a crash of any process and a device restart. Also answered, with no change, to an **identical copy** of the transition the cell applied last: the cell holds `A_next`, and the anchor before it is `A_expected` (decision `Idempotent`) | `A_next` | Move its in-memory state to `α_next` only now, and clear its journal entry (§4.1). Then authorize evidence over `A_next` in the order Committed → (row commit and barrier, if OD-6 keeps them) → AuthorizeReceipt → Sign → Emit (M2 design §12.5; REQ FA-4). Where the adapter is not the device itself, an authenticated `ReadAnchor` readback before AuthorizeReceipt is recommended, but not ruled |
| `Rejected(Mismatch)` | `A_current ≠ A_expected`. A copy of an earlier request that arrives after the cell has moved past it also gets this answer | unchanged; under P0 never applied later | Sign nothing for `A_next`. Clear the journal entry. Authorize no evidence at all until a `ReadAnchor` has refreshed the view and the request has been re-decided against the fresh state by the storage rule. Never resubmit the same change under a new expectation without re-deciding it. Whether a mismatch at a one-writer witness (FA-3(a)) also alerts or quarantines is OD-2. The owner's rule says that a rejected transaction whose lack of effect is established does not quarantine |
| `Rejected(NotSuccessor)` | P2, P3, P4 or the range failed | unchanged; never applied later | Sign nothing. From correct caller code this means a bug or counter exhaustion, so the process stops (fail closed) and authorizes no further evidence. Exhaustion means re-enrolment (FA-8) |
| `Uncertain` | the outcome is unknown: a lost acknowledgement, a timeout, an I/O error with unknown durability, or an adapter retransmission that was itself `Rejected` (DR-5). The request may have taken effect, may not have, and may still take effect later while in flight | `A_expected`, `A_next`, or later | **Quarantine.** StorageUncertain ⟹ Quarantine; Quarantine ⟹ ¬NewEvidenceAuthorization. Write the durable quarantine marker (§4.2). The quarantine is absorbing for the process: no further `AdvanceAnchor`, and no signature of any kind (fresh advance, replay or QUERY) for any key, for the rest of the process. Never treated as success, never retried in-process, never resolved by guessing. The journal entry stays. Resolution happens only in a **new process** after an operator-authorized restart (§4.2), which reconciles first (§4.1) |
| `Unavailable` | the request was **not applied and will never be applied**: the device or its link refused it before any effect | unchanged | Sign nothing and clear the journal entry. Authorize no evidence at all, for any key, until a later `ReadAnchor` succeeds and confirms the process's state (FA-1: a witness that cannot read its anchor refuses to act). A later call is permitted. An adapter that cannot establish "not applied and never will be" must return `Uncertain` instead (DR-5) |

Remarks:

- **`Rejected` carries a reason.** The ruling defines `Rejected` as "the current anchor ≠
  A_expected; nothing changed". A call whose expectation matches but whose `A_next` is not a valid
  successor also changes nothing. It is folded into `Rejected` as `NotSuccessor` (SC-1). The
  simulator counts both reasons separately.
- **Identical retries.** A retried copy of an already-applied request is `Committed` if it is
  identical (same `A_expected`, same `A_next`) and the cell still holds exactly that transition.
  Otherwise it is `Rejected`, and the cell does not change. An adapter that retransmits after a lost
  acknowledgement must turn a `Rejected` answer to the copy into `Uncertain` for its caller: the copy
  says nothing about the original, which may have committed and then been superseded (DR-5).
- **A late landing after `Uncertain` is safe but delays finality.** The compare decides between two
  requests from one `A_expected`. DR-7 asks for a bounded in-flight lifetime so that reconciliation
  is final. That is availability, not safety.

### 4.1 The journal and reconciliation

**Obligation J (journal before the call).** Before it calls `AdvanceAnchor(A_expected, A_next)`, the
caller durably writes a journal entry `(A_expected, A_next, α_next)` to its record store. It clears
the entry once the outcome is known: `Committed`, `Rejected` or `Unavailable`. After a crash, or
after `Uncertain`, the entry stays.
- J mirrors the existing rule of the anchored reference: an intent row carrying `counter + 1` is
  written before the anchor advance (RUN:1683-1709), and the intent the anchor bound is promoted at
  open (RUN:1642-1649).
- **J is a caller obligation, not a new security assumption.** S1 to S7 hold without it. The
  simulator's `no_journal` client violates nothing and only loses anchors (§9). What J buys is
  availability: after K2 or an applied `Uncertain`, the new process can adopt `α_next` instead of
  finding a lost anchor. Signing the state whose root equals the cell's current `R` is signing a
  durably committed anchor, whoever wrote the journal, because `R` binds `α` under collision
  resistance.
- J does not decide OD-14 or where records live (OD-1). The journal is in the untrusted record store,
  and its loss under power failure is that store's durability, which is not modelled here.

**Reconciliation.** It runs as the first anchor operation of a new process: after a crash restart,
after an operator-authorized restart, and at start. It also runs after `Rejected` or `Unavailable`.
With the journal already clear, it is then a plain read that adopts the state of `A_r`. It is a `ReadAnchor` returning `A_r`, followed by this decision
table against the journal:

| `A_r` | Decision | The process may |
|---|---|---|
| `= A_next` of the journal | **committed by reconciliation**: the journaled write landed | adopt `α_next` and authorize evidence over `A_next`. When the old process quarantined, this happens only after the operator-authorized restart (§4.2) |
| `= A_expected` of the journal | **the write did not land** (yet: it may still land while in flight) | continue from `α_expected`. If the old request lands later, it is an external advance to this process, and the compare keeps it safe |
| any other anchor whose state is in the record store | **external advance** (another writer, or the old request landed and was superseded) | adopt the state as its view; sign nothing for it; re-decide any later request against it |
| an anchor with no stored state | **lost anchor** (FA-5) | refuse to start (OD-2) |

The entry is cleared after the decision.

### 4.2 Quarantine, the marker and DG-Q

- **Entering quarantine.** A process that quarantines writes a durable **quarantine marker**, as the
  M2.1 witness does with `<db_path>.quarantined` (M2 design §12.3, which refuses to start with exit
  status 3 while it is present). A deployment recognizes "a restart after quarantine" by this
  marker.
- **Starting with the marker present.** A start that finds the marker refuses. Only an
  **operator-authorized restart** (DG-Q, mandatory and non-waivable) removes the marker and starts a
  new process, and that process reconciles (§4.1) before any signature.
- **A crash without quarantine.** It leaves no marker. An automatic restart is permitted, and it
  reconciles through the journal. A crash is not a quarantine: the outcome it left unknown is
  resolved by the decision table, and a later landing is kept safe by the compare.
- **What the marker does not settle.** The owner ruled that a marker on the storage in question
  cannot satisfy DG-Q (post-merge item 3). The marker narrows the gap; DG-Q stays a deployment gate.
  The simulator assumes that the marker write succeeds. A failed marker write, and keeping a copy of
  the marker in the device, are OD-4 and are not modelled.

## 5. Linearizability

**Requirement L.** All `AdvanceAnchor` and `ReadAnchor` operations on one cell, from every handle,
process and host that can reach it, are linearizable. Each takes effect atomically at a single
point:
- for an operation that returns: between its invocation and its response;
- for an operation without a response (caller crash, lost acknowledgement, timeout, I/O error): at
  some point after its invocation, or never. In linearizability terms it stays pending, and its
  effect may come arbitrarily late (§4, DR-7).

The compare (P1), the checks P2 to P4 and the transition are one atomic step. **Durability is part
of the requirement.** A `Committed` response means the effect survives power loss. No `ReadAnchor`
ever returns a state that a power loss could take away. This is the durable form of
linearizability: the history that survives a crash is a prefix-closed linearization of the
operations before it.

What L gives, stated over the abstract history:
- one sequential history of committed anchors, a chain in `⪯`;
- no two different `A_next` both committed from one `A_expected` (S1);
- a `ReadAnchor` that starts after a `Committed` response returns `A_next` or a later anchor.

## 6. The crash-cut model

The crash points and link faults of one call `AdvanceAnchor(A_expected, A_next)` by process `p`, and
what each may leave behind. The journal entry (§4.1) is written before the call.
- **In flight:** the request was sent and the device has not yet processed it. It may be applied
  later, or never. A request that is never delivered is the dropped case.
- **Leftover columns:** exactly what the simulator records per cut (§9, `CrashCutTest`).
- **Restart column:** the reconciliation decision (§4.1) that the new process can reach.

| Cut or fault | Cell afterwards | In flight | `p` sees | Signature over `A_next` | Restart reconciles to |
|---|---|---|---|---|---|
| K0: crash before sending | unchanged | no | nothing (dead) | none | not landed. **Not simulated separately:** equal to K1 with the request dropped |
| K1: **crash before the write** (sent, not processed) | unchanged at the crash | yes or no | nothing | none | not landed, or, after a later landing, landed (if the read follows it) or external |
| K2: **crash after the write, before the acknowledgement** | `A_next` if P1 to P4 held, else unchanged | no | nothing | none | **landed** (committed by reconciliation), or external when the view was stale. Under REQ's FA-2a discipline, which has no journal, this cut is a lost anchor (REQ:239-241). Without J it is a lost anchor here too (`no_journal`, §9) |
| K3: crash after `Committed`, before signing | `A_next` (or later) | no | `Committed` | none | a plain read (the journal was cleared at `Committed`), adopting `A_next` or later; nothing was signed, so nothing is owed |
| K4: crash after signing, before emitting | `A_next` | no | `Committed` | yes, over a durable anchor | a plain read, as K3. **Not simulated:** the signature is already over a committed anchor, and the restart is K3's |
| F1: **lost acknowledgement** | processed: `A_next` if P1 to P4 held, else unchanged | no | `Uncertain` | none | quarantine; after the operator-authorized restart, landed or external |
| F1r: lost acknowledgement, **adapter retransmits** the identical request | as F1 | no | `Committed` if the copy is `Idempotent`; else `Uncertain` (DR-5) | none | as F1 when `Uncertain` |
| F2: **timeout** | processed or not | maybe | `Uncertain` | none | quarantine; then landed, not landed or external |
| F3: **I/O error with unknown durability** | processed or not; all-or-nothing (DR-1) | maybe | `Uncertain` | none | as F2 |
| F4: **device unavailable** (an advance, or a read; also the first read after a restart) | unchanged; never applied | no | `Unavailable` | none | no signing; read again before any evidence |
| F5: **rogue attempts** `AdvanceAnchor(A_current, X)`: `X` older (rollback), same counter, counter plus two, or generation plus one | unchanged | no | `Rejected(NotSuccessor)` | none | none: P2 and P3 refuse them |
| F6: **duplicate**: a copy of a processed request stays in the network | as processed | the copy | the original's answer | none | the copy is later `Idempotent` or `Rejected` and changes nothing (S5) |
| restart of a **crashed** process | — | — | — | — | automatic; a new process that reconciles first |
| restart of a **quarantined** process | — | — | — | — | only operator-authorized (DG-Q, the marker of §4.2); a new process that reconciles first. An automatic restart here is control (g), caught at S7 |

**Outside the model.** These faults break a requirement of §7 and are not in the correct
configuration. Some are negative controls.
- The device loses a `Committed` write at power loss (DR-2).
- The device state is restored from a snapshot, or cloned (DR-3, DR-4).
- A torn anchor, with counter and root from different writes (DR-1).
- A device that needs two commands for the counter and the root.
- The record store's own durability: a lost journal entry, or a stale record restored (OD-1(b),
  OD-14, the C1 stale-record replay).
- A failed marker write (OD-4).

## 7. Requirements on a backing device

**Every row is a requirement. None is a demonstrated capability. No device is selected, and none
was tested.** What a TPM 2.0 NV index or counter, or an HSM, actually provides is **unverified
here** (REQ §6).

| Id | Requirement | Why (what breaks without it) | Simulator |
|---|---|---|---|
| DR-1 | **Atomic compare-and-advance over the whole `(g, c, R)`.** One operation. Two separate commands, a counter step and a root write, do not satisfy it unless an adapter protocol makes them atomic. Every outcome is all-or-nothing | S1 and S4: control (a) is a device without the compare | the `cas` cell; control (a) |
| DR-2 | **Durable linearizability** (§5): `Committed` survives power loss, and no read observes a state that a power loss can take away | FA-5; REQ:315-316 | assumed by the `cas` cell; not broken by any control here |
| DR-3 | **Non-rollback.** No in-scope fault, operator tool, snapshot restore or reset returns the cell to an earlier `A` within a generation. This is Assumption A itself (REQ FA-1; DG-A1, DG-A2) | S4: control (d) accepts a rollback | control (d) |
| DR-4 | **No clone.** One cell per `(w, g)`; a copy of the cell's state is not a usable cell (FA-3(a), FA-10, DG-A2, OD-12) | S1, between two cells that each accept the same `A_expected` | not simulated (one cell) |
| DR-5 | **Honest outcomes.** `Committed` only if applied durably, or for an identical copy of the transition the cell holds (`Idempotent`, no change). `Rejected` and `Unavailable` only if not applied and never to be applied. Every other case is `Uncertain`, including an adapter retransmission whose copy was `Rejected` after a lost acknowledgement | S5: control (f) applies, then reports `Unavailable` | control (f); F1r and F6 explored |
| DR-6 | **P2 to P4 enforced inside the trusted boundary**, not by the untrusted host | S4 and S6, through the interface itself | controls (d) rollback, (h) same counter, (i) jump, (j) generation change; the rogue attempts of F5 against the correct cell |
| DR-7 | **Bounded in-flight lifetime, or a fence.** A request not processed within a bound the caller knows is never processed; or the device offers a fence that drops older requests | finality of reconciliation after `Uncertain` (availability only; safety holds without it, §4) | late delivery is explored |
| DR-8 | **Counter range.** `c` never wraps or saturates within the service life (FA-8); at `C_max`, `Rejected(NotSuccessor)` | FA-8 | the cell's behaviour at `C_max` is simulated (`c_max = 2`: `Rejected(NotSuccessor)`, a fail-closed stop, no violation; §9). A real counter's width, wrap or saturation is not simulated |
| DR-9 | **Authenticated, fresh reads.** `ReadAnchor`'s proof binds the caller's nonce, `w` and `A_current`, where the device is reached over a link the host controls | an old read replayed makes a caller act on a stale view | not simulated |
| DR-10 | **No clock.** No operation takes or depends on time (FA-9, OD-7) | change 37's bounds | the interface has no time input |
| DR-11 | **One fault domain per witness** (FA-10, DG-A2, ruling item 4) | `\|B_eff\| ≤ 1` against a correlated anchor fault | not simulated |
| DR-12 | **Counter base.** If the device counter does not start at 0, the adapter maps it: `c = device value − base`, with the base fixed at `Provision` (EA-9) | receipts and FA-8 | not simulated |
| DR-13 | **Identical retries.** The cell answers an identical copy of the transition it applied last (`A_current = A_next`, and the anchor before it `= A_expected`) with `Committed` and no change, and every other copy with `Rejected`. This needs the cell to keep the previous anchor, or to bind it into `R` | M3: a retransmission must neither apply twice nor be mistaken for a fresh rejection | F1r and F6 explored; unit tests |

## 8. The caller: a client wrapper

A sketch of the obligations of §4. The simulator's correct client has this shape (§9). It is not an
implementation, and nothing here is in the runtime.

```text
durable per handle: journal (A_expected, A_next, alpha_next) or empty; quarantine marker
process state: view (A or None), alpha, quarantined := false

start:
  if marker present: refuse (exit 3) unless this is an operator-authorized restart (DG-Q),
                     which removes the marker
  view := None                                     # reconcile before anything else

reconcile():
  r := ReadAnchor(nonce)
  if r = Unavailable: refuse for now
  if journal and r = journal.A_next:    view, alpha := r, journal.alpha_next; may sign over r   # landed
  elif journal and r = journal.A_expected: view, alpha := r, its stored state                  # not landed
  elif the record store holds r's state: view, alpha := r, that state; sign nothing for r       # external
  else: refuse to start (lost anchor)
  clear the journal

advance(change):
  if quarantined: refuse                           # absorbing
  if view is None: reconcile()
  alpha' := apply(change, alpha)                   # P6, the storage rule
  A_next := (view.g, view.c + 1, Root(w, view.g, view.c + 1, alpha'))   # P0, P3, P5
  journal := (view, A_next, alpha')                # J: durable before the call
  case AdvanceAnchor(view, A_next) of
    Committed             -> clear journal; view, alpha := A_next, alpha'; authorize and sign over A_next
    Rejected(Mismatch)    -> clear journal; view := None; sign nothing; re-decide after a read
    Rejected(NotSuccessor)-> clear journal; stop (fail closed)
    Unavailable           -> clear journal; view := None; sign nothing
    Uncertain             -> write the marker; quarantined := true; keep the journal; sign nothing, ever
```

## 9. Safety properties and the simulator

**Properties.** The monitor checks them on every transition of every explored state.
- **S1 (no fork).** No two different `A_next` are both applied by the cell from the same
  `A_expected`. A request applied without an acknowledgement counts.
- **S2 (sign only the durable).** At every signature over `A`, `A` is in the cell's durable history.
- **S2' (sign only after this process's Committed, or a monitored reconciliation).** Every
  signature by process `p` over `A` consumes a grant held by `p`. Only the **monitor** sets grants,
  never the client's code (re-review N1). **What enforces it:** after every client step the monitor
  overwrites the grant itself. It sets the grant to `A_next` on `Committed` and resets it on every
  other outcome (`Rejected`, `Unavailable`, `Uncertain` or a crash). On every read it discards the
  grant the client's reconciler returned and applies its own rule. Control (k4), a client that writes
  the grant on `Uncertain`, is caught at S2' (fix round 3, R-1). There are two sources:
  - a `Committed` answer that the environment gave to `p`'s own call with `A_next = A`;
  - a read by `p` returning `A`, when `A` equals the handle's ghost `mu` and the handle's ghost `mq`
    is false. `mu` is the last `A_next` of this handle's calls that got no answer: it is set when a
    call ends in `Uncertain` or a crash, cleared by any answer, and resolved by the next read. `mq`
    is set when the handle's process enters quarantine and cleared only by an operator-authorized
    restart.

  This is the decision table's "landed" row (§4.1), computed independently from the durable
  unanswered request, the value read back and the quarantine and authorization state. In the
  correct model the monitor's grants equal the client's "landed" decisions: 94 on `(2, 2)` and 980
  on `(2, 3)`. S2 alone accepts a signature made before the acknowledgement over an anchor that
  happened to be applied. S2' does not (review I1).
- **S3 (quarantine is absorbing).** A process that has seen `Uncertain` never signs again.
  **What enforces it (fix round 4):** the monitor's own ghost `mx`, never the client's `uncertain`
  flag. `mx` is set from the device's answer itself, at the point where the grant is reset and before
  the client reacts. It is cleared only when a new process starts. Control (k5), a client that
  receives `Uncertain` and sets neither flag nor quarantine, is caught at S3.
- **S4 (never backwards).** Every durable change of the cell keeps `g` and raises `c`. A change that
  keeps `c` is a sideways move and is also a violation.
- **S5 (no effect without success).** These leave the cell unchanged, and no signature answers them:
  - a call answered `Rejected` or `Unavailable`;
  - every refused rogue attempt;
  - every later delivery of a copy of an answered request.
- **S6 (a +1 chain).** Every durable change of the cell is a valid successor: the same `g`, and `c`
  plus exactly one. This is P3 and DR-6 as a property (review I2). A counter jump passes S4 and
  fails S6. The monitor states this rule itself and shares no code with any cell's rule (re-review
  N2). Control (l) weakens the `cas` cell's own rule, and a test patches the library's
  `valid_successor` wherever the package binds it. In both cases the explorer still reports S6.
- **S7 (DG-Q).** A handle whose process quarantined, and whose marker is therefore set, restarts only
  through an operator-authorized restart (review I3).

The first suite (`test_anchor_sim.py`) names S1 to S5 (`PROPERTIES`). The fix-wave suite
(`test_anchor_sim_fixwave.py`) names all eight (`ALL_PROPERTIES`). The monitor checks all eight in
every run.

**The simulator.** `verification/anchor_sim/`, stdlib Python.

The model:
- One cell is shared by several handles, one process each at a time. Every handle opens at the
  genesis anchor, which is the pinned reference's two-handle situation.
- Each attempt is one `AdvanceAnchor` call, journaled first (J). The faults of §6 are injectable at
  every call:
  - K1 (in flight or dropped), K2 and K3;
  - F1 and F1r;
  - F2 and F3, each processed now or left in flight;
  - F4 on advances, reads and the first read after a restart;
  - F6.
- In-flight requests and copies may be delivered later. A request never delivered is the dropped
  case.
- A rogue caller may make one attempt of any F5 kind.
- A crashed process may restart automatically. A quarantined one restarts only through the
  operator-authorized transition. In either case it is a new process whose first step is the
  reconciliation of §4.1.
- The record store is shared by the handles, and every anchor a correct caller sends was journaled
  first.
- `R` is the SHA-256 root of §2; the simulator stands in `(R_expected, change label)` for
  `canonical(α_next)`.
- The correct client is §8.

The explorer visits every reachable state once (depth-first, with a visited set) and checks every
transition. A violating transition is recorded with a trace and is not expanded.

Three reductions keep the state space manageable. Each preserves every reachable violation:
- **Check-only steps.** Some transitions change only a monotone budget counter or remove a pending
  entry, so their successor's behaviours are a subset of the current state's. These are: a refused
  rogue attempt, a read answered `Unavailable`, and a delivery that leaves the cell unchanged. They
  are checked but not expanded. A refused rogue check that repeats for the same (current, previous,
  target) anchors is skipped.
- **No explicit drop.** A request that is never delivered is the dropped case, so there is no
  separate drop transition.
- **Restart with its first read.** A restart is invisible to every other handle, so "restart; X;
  read" is the same as "X; restart and read". The restart and its first read are therefore one
  transition, with a variant whose read is `Unavailable`.

The graph is acyclic (checked), so the explorer also computes the largest number of signatures on
any run. Terminal states are states with only check-only steps left.

**Bounds** (the stated schedules), `(handles, attempts per handle)`:
- `(2, 2)`, `(2, 3)`, `(3, 2)` and `(3, 3)`;
- per run: at most 2 injected faults of any kind together, 1 restart per handle and 1 rogue attempt.

**Results. Model-checked within bounds (simulator, exhaustive over the stated schedules)**, from
`cd "$(mktemp -d)" && nice -n 19 python3 -I verification/test_anchor_sim.py` and
`.../test_anchor_sim_fixwave.py` on 2026-11-30 (fix-wave model):

| Schedule `(handles, attempts)` | Distinct states | Transitions | Terminal states | Most signatures on one run | Violations of S1 to S7, S2' |
|---|---|---|---|---|---|
| (2, 2) | 5,868 | 15,423 | 1,156 | 3 | none |
| (2, 3) | 48,142 | 126,181 | 6,532 | 5 | none |
| (3, 2) | 147,256 | 493,335 | 11,775 | 4 | none |
| (3, 3) | 4,031,062 | 13,472,994 | 195,645 | 7 | none |

Run times at `nice -n 19`:
- `test_anchor_sim.py`: 26 tests, 1,040 s;
- `test_anchor_sim_fixwave.py`: 17 tests, 44 s;
- the `(3, 3)` correct run alone: 168 s, with a peak resident memory of 1,582 MB (measured in a
  separate run).

The reviewed model's counts (6,495 to 3,655,783 states) are not comparable: the fix wave added
journals, markers, copies and rogue kinds, and the reductions above.

To list the counts quickly: `cd "$(mktemp -d)" && nice -n 19 python3 -I verification/anchor_sim
--quick`.

**Non-vacuity (review M1).** The tests require, on `(2, 2)`:
- all four outcomes and both `Rejected` reasons occur;
- every fault kind of §6 occurs;
- restarts, operator-authorized restarts and late deliveries occur;
- all four reconciliation decisions occur: landed, not landed, external, and landed after an
  operator-authorized restart.

They also require that each property's **antecedent** is reached. The counters are:

| Property | Antecedent counted (correct configuration, (2, 2)) | Count |
|---|---|---|
| S1 | a request reached the cell from an `A_expected` that already had a different applied successor | 4,448 |
| S2 | a signature was made | 2,920 |
| S2' | an applied request left its process without `Committed` (K2, F1, applied F2/F3, a late landing), or a reconciliation found it landed | 1,406 |
| S3 | an `Uncertain` answer reached a process | 2,356 |
| S4 | a rogue rollback or generation-change attempt reached the cell (identical refused checks skipped) | 43 |
| S5 | a `Rejected(Mismatch)` answer, a refused rogue attempt, or a copy delivered late | 3,385 |
| S6 | a rogue same-counter or jump attempt reached the cell (identical refused checks skipped) | 30 |
| S7 | a quarantined process's handle restarted | 286 |

The other `(2, 2)` tallies:
- reconciliation decisions: 94 landed (44 of them after an operator-authorized restart), 52 not
  landed, 416 external;
- `Rejected`: 1,308 `Mismatch` and 73 `NotSuccessor`;
- copies delivered late: 684 `Idempotent` and 1,320 `Rejected`, none applied;
- restarts: 698, of which 286 were operator-authorized.

**Crash-cut leftovers**, on `(2, 2)`. Each leftover is (`A_next` durably applied, request in
flight, a signature over `A_next`), recorded at the moment of the crash:
- K1 leaves `(no, yes, no)` or `(no, no, no)`;
- K2 leaves `(yes, no, no)` when P1 held, or `(no, no, no)` when the view was stale;
- K3 leaves `(yes, no, no)`.

These match §6. With control (c), K1 also leaves `(no, no, yes)`: a signature over an anchor that is
never committed.

**Negative controls.** Each must violate its intended property. The unmutated partner is the
correct configuration, which violates nothing. Controls (a) to (f) run on all four schedules, and
(c') to (j) on the three smaller ones.

Each cell gives the number of violating transitions of the intended property, then the distinct
states explored. Violating transitions are not expanded, so a control explores fewer states.

| Control | Planted fault | Intended | (2, 2) | (2, 3) | (3, 2) | (3, 3) | Also violated |
|---|---|---|---|---|---|---|---|
| (a) | device without compare: a blind write checked only against the caller's own view, as the pinned `WitnessAnchor.advance` | S1 | 2,126; 1,944 | 7,072; 6,532 | 20,175; 10,030 | 67,938; 34,477 | S4, S5, S6 |
| (b) | client treats `Uncertain` as success and signs `A_next` | S2 | 1,632; 4,837 | 9,620; 41,759 | 48,864; 118,693 | 935,796; 3,464,047 | S2', S3 |
| (c) | client signs `A_next` when it sends the request | S2 | 24; 1 | 24; 1 | 36; 1 | 36; 1 | S2' |
| (c') | client signs after the write, before the answer | S2' | 380; 121 | 380; 121 | 1,170; 277 | — | S2 (202; 202; 681). S2' alone catches 178, 178 and 489 signatures over applied anchors |
| (d) | device compares but accepts any `A_next` of the same generation, so a rollback succeeds | S4 | 16,950; 5,868 | 191,140; 48,142 | 510,778; 147,256 | 20,028,286; 4,031,062 | S6 |
| (e) | client keeps going after `Uncertain` with `A_next` as its expectation, no reconciliation | S3 | 134; 6,439 | 3,100; 57,390 | 2,691; 159,145 | 256,569; 4,731,532 | S5 (6; 54; 27; 1,116), a copy landing late |
| (f) (added) | device applies the write and then reports `Unavailable` | S5 | 196; 5,374 | 1,278; 43,512 | 3,606; 138,973 | 76,158; 3,790,687 | none |
| (g) | supervisor restarts a quarantined process without operator authorization | S7 | 286; 5,868 | 2,290; 48,142 | 7,182; 147,256 | — | none |
| (h) | device accepts a same-counter rewrite | S4 | 5,868; 5,868 | 48,142; 48,142 | 147,256; 147,256 | — | S6 |
| (i) | device accepts a counter jump | S6 | 5,868; 5,868 | 48,142; 48,142 | 147,256; 147,256 | — | none (a jump raises `c`) |
| (j) | device accepts a generation change through `AdvanceAnchor` | S4 | 5,868; 5,868 | 48,142; 48,142 | 147,256; 147,256 | — | S6 |

Notes on the controls:
- **(c) and (c').** Control (c) is caught at its first call, because a signature at send time
  precedes any commit, so S2 sees it at once. Control (c') signs after the write and before the
  answer, which is the reviewer's probe.
  - **On the reviewed code** (7d909f7, extracted to scratch, the reviewer's probe with S2' evaluated
    at each such signature), S2' catches **376 of the reviewer's 376** cases on `(2, 2)` and **920
    of 920** on `(2, 3)`: signatures over applied anchors answered `Uncertain` or crashed, which S1
    to S5 all pass.
  - In the fix-wave model, `s2prime_only` counts the signatures that S2' catches and S2 passes.
- **(e), a finding (review M2).** Control (e) keeps going after `Uncertain`, using its own `A_next`
  as its next expectation.
  - **Without copies** (the reviewed model), it broke only S3. The compare alone kept S1, S2, S4 and
    S5. Within that model, quarantine therefore added nothing to safety beyond S3; its value lay
    outside the model (the records, OD-14).
  - **With copies** (F6, review M3), (e) also breaks S5. Its guessed expectation can be ahead of the
    cell. The request is `Rejected`, a copy stays in flight, the original then lands, and the copy
    applies.
  - So within this model, **P0 alone protects S5**: a caller that never guesses an expectation never
    has a rejected request land later. Quarantine protects S3 only.
    - The re-reviewer checked this with a client that skips quarantine after `Uncertain` but reads
      and reconciles in-process, so it keeps P0. That client violates only S3 (522 on (2,2), 6,000
      on (2,3)), never S5 (N4).
    - (e) still keeps S1, S2, S2', S4, S6 and S7.
- **(a).** Control (a) also violates S4 and S6 (the second blind write keeps `c = 1`) and S5 (a copy
  is blind-written).
- **(b).** Control (b) violates S2' and S3 as well as S2.
- **(g).** Control (g) violates S7 alone. After the unauthorized restart, the new process reconciles
  correctly; what is wrong is only that nobody authorized it.
- **(i).** Control (i) violates S6 alone, because a jump raises `c`.

**Fix round 2 controls**, `test_anchor_sim_round2.py`, on `(2, 2)` and `(2, 3)`. Each cell gives the
number of violating transitions, then the distinct states:

| Control | Planted fault | Intended | (2, 2) | (2, 3) | Also violated |
|---|---|---|---|---|---|
| (k1) | the reconciler signs over an external advance | S2' | 282; 5,120 | 1,982; 43,372 | none |
| (k2) | the reconciler treats "not landed" as landed | S2' | 272; 5,166 | 2,176; 39,798 | none |
| (k3) | every read grants a signature | S2' | 982; 1,740 | 2,834; 4,354 | none |
| (k4) (fix round 3) | the client writes the grant on `Uncertain` and signs later | S2' | 1,062; 5,892 | 6,508; 48,178 | S2 (644; 3,776), where the write did not land; since fix round 4 also S3 (1,062; 6,508), because k4 never sets its own `uncertain` flag either |
| (k5) (fix round 4) | the client receives `Uncertain`, sets neither its `uncertain` flag nor quarantine, re-reads and signs later in the same process | S3 | 522; 7,333 | 6,000; 64,053 | none (it keeps P0, so S5 holds) |
| (l) | the `cas` cell's own successor rule weakened to accept jumps | S6 | 5,868; 5,868 | 48,142; 48,142 | none |

The re-reviewer's mutants were re-run on this code (its `mutants.py`):
- the three reconciliation mutants are now caught at S2' (282, 272 and 982 on (2,2));
- `valid_successor` patched for both the device and the monitor is now caught at S6 (5,868 on
  (2,2));
- the remaining mutant, a quarantine turned into a crash without a marker, still passes. The
  monitor's quarantine ghost follows the client's entry into quarantine, and an unmarked crash
  restarts automatically (SC-10, OD-4).

**Without the journal.** The `no_journal` client (an availability variant, not a safety control)
violates nothing. It loses its anchor after K2 or an applied `Uncertain`, which is REQ's FA-2a cost
(REQ:239-241):

| Schedule | Distinct states | Violations | Lost anchors (reads that find no stored state) |
|---|---|---|---|
| (2, 2) | 4,904 | none | 220 |
| (2, 3) | 36,984 | none | 1,672 |
| (3, 2) | 116,974 | none | 3,855 |

With the journal, the correct client loses no anchor on any schedule. The counter range is checked
with `c_max = 2` on `(2, 2)`: 5,256 states, no violation, and 372 fail-closed stops after
`Rejected(NotSuccessor)`.

**The pinned reference, reproduced.** `ReferenceReproductionTest` loads the pinned runner read-only
through `verification/kernel_parity/reference_adapter.py`, which checks the sha256 pin. It opens two
`WitnessAnchor` handles on one fresh anchor file. Both `advance` calls return 1 (Measured, in the
test's own temporary directory). The file keeps the second handle's record, and the first handle
still holds its own. The simulator's `no_compare` device gives the same pair of counters; the `cas`
cell answers the second call `Rejected`.

**Simulated (review M4).**
- `Rejected(Mismatch)` and `Rejected(NotSuccessor)` are told apart and counted.
- P2: the rogue generation attempt is refused, and control (j) is caught.
- The counter range: with `c_max = 2`, exhaustion gives `Rejected(NotSuccessor)`, the correct client
  stops, and nothing is violated.
- Identical retries and copies.

**Not simulated.**
- K0 (equal to K1 with the request dropped) and K4 (a signature over a committed anchor, then a
  restart that is K3's).
- DR-2, DR-3 and DR-4 as device faults, except in controls (d), (h), (i) and (j).
- DR-7 and DR-9 to DR-12 (DR-8 only at `C_max`, as above).
- The record store's own durability, and the marker's (OD-4).

**What the simulator is not.**
- It is not evidence about a device: DR-1 to DR-13 stay requirements.
- It is not a model of the pinned reference, beyond the two-handle reproduction.
- It is not a TLA+ model. A TLA+ counterpart and a refinement mapping to `WitnessAnchor.tla`'s
  `anch` remain open (REQ §2.3; OD-13).
- It is built separately from `verification/refinement/s_q.py` (R1c's quarantined-store layer, the
  nearest prior art; critic O1). Whether an anchor layer should sit on top of `S_Q` is a question
  for the owner (§12).

## 10. Reconciliation with EXT-02's seven-field anchor

EXT-02 states `A = (w, g, c, origin, seed_required, quiet_done, M)`, with compare-and-advance over
`(g, c, root)`. The owner's ruling states `A = (g, c, R)`. They agree on the compared triple. The
remaining fields go inside `R` (they are part of `α`) or are deferred:

| EXT-02 field | What it would carry | Here | Reason |
|---|---|---|---|
| `w` | witness identity | **Requirement, as binding, not as a field.** It is bound into `R` (§2) and fixed per cell (DR-4) | A cell per `(w, g)` plus `w` inside `R` rejects a foreign state at the compare (FA-3(c)) without a device-visible identity field. A device-held identity is part of provisioning and attestation (OD-3, FA-6) |
| `g` | generation | **Requirement: a field of `A`**, constant through `AdvanceAnchor` (P2) | identical to the ruling |
| `c` | counter | **Requirement: a field of `A`**, plus exactly one per advance (P3) | identical to the ruling; P3 is stricter than "monotonic" (SC-2) |
| `origin` | `fresh` or `reenrolled` | **Requirement: inside `R`** (part of `α`); it never changes within `g` (FA-7), which the caller checks (P6) | it is state the witness acts on, so it must be committed; it needs no device field |
| `seed_required` | keys still to be seeded after re-enrolment | **Requirement: inside `R`**; it only shrinks, by a seed or a write of that key (FA-7, P6) | as `origin` |
| `quiet_done` | the quiet period ran once (change 37) | **Deferred**, with a recommended default of inside `R`, set by an `AdvanceAnchor` of its own | Inside `R`, no FA-2a exemption is needed and the G6 pattern cannot arise (P3 forbids a same-counter rewrite). The cost is one device step per re-enrolment, and later counter values one higher than change 36's (OD-10). Outside `R`, under FA-7's exemption, `R` would not commit to the whole state, which EXT-02's "complete" binding and REQ's FA-2a both disfavour. The choice is the owner's (scout R-3) |
| `M` | the authenticated per-key map `(c_k, h, seq, sd)` | **Requirement: inside `R`**, the complete map (§2). **Deferred:** membership and non-membership proofs | A flat root over the canonical whole state is verified by recomputing it, so no proofs are needed. A Merkle-style root, which would let a device with logic check a one-key change, would need EXT-02's membership and non-membership proofs. Not needed for the interface or the simulator |
| the seven-tuple as the compared operand | — | **Rejected** | The ruling fixes `A = (g, c, R)`. Comparing seven fields would make a variable-size map device-visible and the atomic compare unbounded in size. Moving the five extra fields into `R` gives the same binding with a 256-bit device-visible value |
| EXT-02's transition rules (sequence never regresses, equal sequence only as exact replay, height-only order insufficient) | — | **Requirement, on the caller** (P6) | They are REQ's order `⪯` and the runner's rule (RUN:1576) |
| EXT-02's "no separate unbound counter and digest writes treated as atomic" | — | **Requirement** (DR-1) | same content |
| EXT-02's "a snapshot of the device itself must not be a valid restore mechanism" | — | **Requirement** (DR-3, DR-4) | same content |

EXT-02 stays data. Its OD-1 to OD-14 are not REQ's (state.json, post-merge item 11). Nothing here
applies them.

## 11. REQ's OD-1 to OD-14 against the interface

"Addressed" means the interface takes a position that settles the question as far as the interface
goes. It does not mean the owner decided it.

| OD | Question (REQ §5) | Status | What the interface does, and what stays open |
|---|---|---|---|
| OD-1 | anchor architecture: (a) records in the device, (b) counter plus records outside, (c) an HSM with the whole state | **Partly addressed** | The boundary is architecture-neutral. (a) and (c) meet it if the device compares and stores the whole `(g, c, R)`. (b) needs a device holding `(g, c, R)` atomically (DR-1). No option is chosen |
| OD-2 | anchor faults and quarantine; failed verification at open; exit statuses | **Partly addressed** | Fixed by the ruling and applied here: `Uncertain` → quarantine (absorbing) with a durable marker; a restart after quarantine only operator-authorized (§4.2); `Unavailable` and `Rejected` → no signing; the reconciliation decision table (§4.1). Open: the exit statuses (M2.1's exit 3 is cited, not ruled for the anchor); whether a `Mismatch` also quarantines or alerts; a lost anchor at open against operator recovery |
| OD-3 | attestation (FA-6) | **Not addressed** | DR-9's read proof needs a device key; attestation of that key and the code is outside the interface |
| OD-4 | a quarantine marker in the device | **Partly addressed** | §4.2 uses a durable marker in the witness's storage, as M2.1 does, to recognize a restart after quarantine, and the simulator assumes that it is written reliably. Whether a copy is kept in the device stays open. DG-Q stays a mandatory gate either way, and the owner ruled that a marker on the storage in question cannot satisfy it (post-merge item 3) |
| OD-5 | parameter values | **Not addressed** | — |
| OD-6 | sequence in anchored mode | **Partly addressed** | `Committed` precedes AuthorizeReceipt and Sign. Whether the database row commit and barrier must also precede Sign is not decided |
| OD-7 | an anchor clock | **Partly addressed** | The interface has no time input (DR-10), matching REQ's proposal "no". The owner's decision on any future clock use stays open |
| OD-8 | retiring old keys | **Not addressed** | `AdvanceAnchor` never changes `g`; retirement belongs to re-enrolment and the roster act |
| OD-9 | two lost anchors in one set | **Not addressed** | — |
| OD-10 | compatibility of the anchored witness | **Partly addressed** | P3 keeps change 36's counter values for record writes. `quiet_done` inside `R` would shift them (§10). Receipt formats are not touched |
| OD-11 | threat-model scope | **Partly addressed** | §6 lists the faults in the model and those outside it. Physical and vendor attacks stay outside by REQ §4.2's proposal, which is not confirmed |
| OD-12 | virtual and firmware TPMs | **Partly addressed** | DR-3 and DR-4 state what such a device would have to meet. Admissibility is not decided |
| OD-13 | formal gates before M5 code | **Partly addressed** | This delivers the simulator and crash-cut tests that post-merge item 8 asks for "before any hardware binding". None of REQ's five candidate formal items is done here: G1 with the full model, the FA-1 refinement, the FA-2 stale-record scenario, the FA-5 power-loss action, a complete `an_f2_restore` |
| OD-14 | record binding under OD-1(b): FA-2a's discipline, or a device-held `(n, H(record))` committed atomically | **Not closed** | The interface has the shape of REQ's second option: a device-held `(c, R)` committed atomically by compare-and-advance, with the caller's journal J giving the fall-forward after a crash in the window. It does not close OD-14, for three reasons. The owner ruled that defining the interface does not close it. Whether any device offers DR-1 is unverified. The record store's own durability and the C1 stale-record replay are not modelled here. REQ's interim rule ("Until the owner decides, FA-2 is stated with FA-2a") stands |

## 12. Specification choices and concerns for the owner

Nothing here is decided.

- **SC-1.** `Rejected` carries a reason: `Mismatch`, the ruling's case, or `NotSuccessor`, when P2 to
  P4 or the range failed. Both mean nothing changed and the request is never applied later (under
  P0).
- **SC-2.** `c_next = c_expected + 1`, which is stricter than the ruling's monotonicity. It is
  enforced as S6.
- **SC-3.** `ReadAnchor` and `Provision` are needed beside `AdvanceAnchor`.
- **SC-4.** `Unavailable` is defined as "known not applied and never to be applied".
- **SC-5.** A request in flight after `Uncertain` can land after reconciliation. That is safe, and
  DR-7 gives finality.
- **SC-6.** Where `quiet_done` lives (§10).
- **SC-7.** Whether a future anchor layer should build on `S_Q` (critic O1).
- **SC-8, new.** P0: the caller sends only an expectation it obtained from the cell. Without P0, a
  copy of a `Rejected` request can land later (control (e) with F6).
- **SC-9, new.** Identical retries are `Committed` idempotently and other copies are `Rejected`
  (DR-13). An adapter retransmission whose copy is `Rejected` reports `Uncertain`.
- **SC-10, new.** J, the marker and P0 rest on the controller rulings recorded in
  `.claude/state.json` ("Assumption A controller rulings"). The owner may overrule them. A crash
  without quarantine restarts automatically and reconciles through J.
- **Consistency.** No internal inconsistency was found in the owner's semantics, and the review found
  none either.
  - The four outcomes, the quarantine rule, "uncertain is never success", J and DG-Q are jointly
    satisfiable. S1 to S7 and S2' hold in every explored state.
  - No new security assumption beyond Assumption A was needed. DR-1 to DR-6 and DR-13 restate what a
    trusted compare-and-advance that is never rolled back means. J and P0 are caller obligations;
    the marker's reliability is OD-4.

  This is a bounded result, not a proof.

