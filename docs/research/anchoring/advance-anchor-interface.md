# AdvanceAnchor: the compare-and-advance anchor interface (Assumption A, track A-IF)

Date: 2026-11-30. Status: **a specification; research only.** Nothing here is runtime or kernel
code, and no hardware is selected. Every property of a backing device below is a **requirement,
not a demonstrated capability**. Simulator results are labelled **Model-checked within bounds
(simulator, exhaustive over the stated schedules)**: they say nothing about a device, about the
pinned reference or about the Rust witness. **OD-14 is not closed by this document** (§11).
Production stays NO-GO; O5.1 stays on HOLD.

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
| `Committed` | P1 to P4 held; the cell is now `A_next`, **durably**: it survives power loss, a crash of any process and a device restart | `A_next` | Move its in-memory state to `α_next` only now. Then authorize evidence over `A_next` in the order Committed → (row commit and barrier, if OD-6 keeps them) → AuthorizeReceipt → Sign → Emit (M2 design §12.5; REQ FA-4). Where the adapter is not the device itself, an authenticated `ReadAnchor` readback before AuthorizeReceipt is recommended (the scout's step S4). This is not a ruling |
| `Rejected(Mismatch)` | `A_current ≠ A_expected` | unchanged; the request is never applied later | Sign nothing for `A_next`, and authorize no evidence at all until a `ReadAnchor` has refreshed its view and the request has been re-decided against the fresh state by the storage rule. Never resubmit the same change under a new expectation without re-deciding it. At a witness with one writer (FA-3(a)), a mismatch means a clone or a second process. Whether that also alerts or quarantines is left to OD-2. The owner's rule says a rejected transaction whose lack of effect is established does not quarantine |
| `Rejected(NotSuccessor)` | P2, P3, P4 or the range failed | unchanged; never applied later | Sign nothing. From correct caller code this means a bug or counter exhaustion, so the process authorizes no further evidence and stops (fail closed). Exhaustion leads to re-enrolment (FA-8) |
| `Uncertain` | the outcome is unknown: lost acknowledgement, timeout, an I/O error with unknown durability. The request may have taken effect, may not have, and may still take effect later while it is in flight | `A_expected`, `A_next`, or later | **Quarantine.** StorageUncertain ⟹ Quarantine; Quarantine ⟹ ¬NewEvidenceAuthorization. The quarantine is absorbing for the process: no further `AdvanceAnchor`, no signature of any kind (fresh advance, replay or QUERY) for any key, for the rest of the process. Never treated as success, never retried in-process, never resolved by guessing. Resolution happens only in a **new process** after an operator-authorized restart (DG-Q, mandatory and non-waivable), whose first anchor operation is `ReadAnchor` |
| `Unavailable` | the request was **not applied and will never be applied**; the device or its link refused before any effect | unchanged | Sign nothing. Authorize no evidence at all, for any key, until a later `ReadAnchor` succeeds and confirms the process's state (FA-1: a witness that cannot read its anchor refuses to act). A later call is permitted, because nothing is uncertain. An adapter that cannot establish "not applied and never will be" must return `Uncertain` instead (DR-5) |

Two remarks:

- **`Rejected` carries a reason.** The ruling defines `Rejected` as "the current anchor ≠
  A_expected; nothing changed". A call whose expectation matches but whose `A_next` is not a valid
  successor also changes nothing and needs an answer. It is folded into `Rejected` with the reason
  `NotSuccessor` rather than made a fifth outcome. Both reasons carry the same guarantee (nothing
  changed, never applied later), and the caller never signs on either. Recorded as SC-1 (§12).
- **A late landing after `Uncertain` is safe but delays finality.** A request in flight can be
  applied after its caller quarantined, and even after a new process has read the anchor. The
  compare makes this safe: whichever of the two requests from the same `A_expected` lands first
  wins, and the other is `Rejected`. The simulator includes late delivery (§9). The new process's
  view can still go stale once. DR-7 asks the device or adapter to bound the lifetime of a request
  in flight, so that reconciliation is final; that is an availability requirement, not a safety
  one.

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

The crash points and link faults of one call `AdvanceAnchor(A_expected, A_next)` by process `p`,
and what each may leave behind. "In flight" means the request was sent and the device has not yet
processed it, so it may be applied later or dropped. The leftover columns are exactly what the
simulator records per cut (§9, `CrashCutTest`).

| Cut or fault | Cell afterwards | In flight | `p` sees | Signature over `A_next` | Obligation and what a restart finds |
|---|---|---|---|---|---|
| K0: crash before sending | unchanged | no | nothing (dead) | none | the restarted process reads the cell (`ReadAnchor`) and re-decides |
| K1: **crash before the write** (sent, not processed) | unchanged at the crash | yes or no | nothing | none | as K0; a later landing (P1 decides it) is safe (§4) |
| K2: **crash after the write, before the acknowledgement** | `A_next` if P1 to P4 held, else unchanged | no | nothing | none | the new process reads `A_next`: a durable anchor for which no evidence was emitted. That is safe, and the state it names must be recoverable by the caller's record design (OD-1, OD-14). Under REQ's FA-2a write discipline this cut is a lost anchor (REQ:239-241) |
| K3: crash after `Committed`, before signing | `A_next` (or later, by other writers) | no | `Committed` | none | as K2; nothing was signed, so nothing is owed |
| K4: crash after signing, before emitting | `A_next` | no | `Committed` | yes, over a durable anchor | none; the signature is over a committed anchor |
| F1: **lost acknowledgement** | processed: `A_next` if P1 to P4 held, else unchanged | no | `Uncertain` | none | quarantine (absorbing) |
| F2: **timeout** | processed or not | maybe | `Uncertain` | none | quarantine |
| F3: **I/O error with unknown durability** | processed or not; all-or-nothing (DR-1) | maybe | `Uncertain` | none | quarantine |
| F4: **device unavailable** | unchanged; never applied | no | `Unavailable` | none | no signing; re-read before any evidence |
| F5: **rollback attempt**, `AdvanceAnchor(A_current, A_old)` with `c_old < c_current` | unchanged | no | `Rejected(NotSuccessor)` | none | none: P3 refuses it |
| restart of a crashed process, or an operator-authorized restart of a quarantined one (DG-Q) | — | — | — | — | a new process. Its first anchor operation is `ReadAnchor`. It inherits no view, no acknowledgement and no quarantine. The quarantine of the old process ended with that process |

**Outside the model.** These faults break a requirement of §7 and are not in the correct
configuration. Some are negative controls.
- The device loses a `Committed` write at power loss (DR-2).
- The device state is restored from a snapshot, or cloned (DR-3, DR-4).
- A torn anchor, with counter and root from different writes (DR-1).
- A device that needs two commands for the counter and the root. The scout's scratch prototype (not
  repository evidence) found such a device safe, but it lost its anchor at the cut between the two
  commands.
- Per-key records kept outside the device and their loss (OD-1(b), OD-14).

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
| DR-5 | **Honest outcomes.** `Committed` only if applied durably. `Rejected` and `Unavailable` only if not applied and never to be applied. Every other case is `Uncertain` | S5: control (f) applies, then reports `Unavailable` | control (f) |
| DR-6 | **P2 to P4 enforced inside the trusted boundary**, not by the untrusted host | S4, through the interface itself: control (d) | control (d) |
| DR-7 | **Bounded in-flight lifetime, or a fence.** A request not processed within a bound the caller knows is never processed; or the device offers a fence that drops older requests | finality of reconciliation after `Uncertain` (availability only; safety holds without it, §4) | late delivery is explored |
| DR-8 | **Counter range.** `c` never wraps or saturates within the service life (FA-8); at `C_max`, `Rejected(NotSuccessor)` | FA-8 | not simulated |
| DR-9 | **Authenticated, fresh reads.** `ReadAnchor`'s proof binds the caller's nonce, `w` and `A_current`, where the device is reached over a link the host controls | an old read replayed makes a caller act on a stale view | not simulated |
| DR-10 | **No clock.** No operation takes or depends on time (FA-9, OD-7) | change 37's bounds | the interface has no time input |
| DR-11 | **One fault domain per witness** (FA-10, DG-A2, ruling item 4) | `\|B_eff\| ≤ 1` against a correlated anchor fault | not simulated |
| DR-12 | **Counter base.** If the device counter does not start at 0, the adapter maps it: `c = device value − base`, with the base fixed at `Provision` (EA-9) | receipts and FA-8 | not simulated |

## 8. The caller: a client wrapper

A sketch of the obligations of §4. The simulator's correct client is this shape (§9). It is not an
implementation, and nothing here is in the runtime.

```text
process state: view (A or None), alpha, quarantined := false

advance(change):
  if quarantined: refuse                           # absorbing
  if view is None:
    r := ReadAnchor(nonce)                         # reconciliation
    if r = Unavailable: refuse
    view, alpha := r, the stored state whose root is r.R, else refuse to start (lost anchor)
  alpha' := apply(change, alpha)                   # P6, the storage rule
  A_next := (view.g, view.c + 1, Root(w, view.g, view.c + 1, alpha'))   # P3, P5
  case AdvanceAnchor(view, A_next) of
    Committed     -> view, alpha := A_next, alpha'; authorize and sign evidence over A_next
    Rejected(_)   -> view := None; sign nothing; re-decide the request after a read
    Unavailable   -> view := None; sign nothing
    Uncertain     -> quarantined := true; sign nothing, ever again in this process
```

## 9. Safety properties and the simulator

**Properties.** The monitor checks them on every transition of every explored state.
- **S1 (no fork).** No two different `A_next` are both applied by the cell from the same
  `A_expected`. A request applied without an acknowledgement counts.
- **S2 (sign only the durable).** At every signature over `A`, `A` is in the cell's durable history.
- **S3 (quarantine is absorbing).** A process that has seen `Uncertain` never signs again.
- **S4 (never backwards).** Every durable change of the cell keeps `g` and raises `c`. A change that
  keeps `c` is a sideways move and is also a violation.
- **S5 (no effect without success).** A call answered `Rejected` or `Unavailable`, and every refused
  rollback attempt, leaves the cell unchanged. No signature answers such a call.

**The simulator.** `verification/anchor_sim/`, stdlib Python. Tests:
`verification/test_anchor_sim.py`.

The model:
- One `cas` cell is shared by several handles, one process each at a time. Every handle opens at the
  genesis anchor, which is the pinned reference's two-handle situation.
- Each attempt is one `AdvanceAnchor` call. The faults of §6 are injectable at every call:
  - K1, with the request left in flight or dropped;
  - K2 and K3;
  - F1;
  - F2 and F3, each either processed now or left in flight;
  - F4, on advances and on reads.
- In-flight requests may later be delivered or dropped.
- A rogue caller may attempt a rollback to any older anchor in the history.
- A crashed or quarantined process may restart once as a new process, which reads the anchor first.
- The correct client is §8.
- `R` is the SHA-256 root of §2. The simulator stands in `(R_expected, change label)` for
  `canonical(α_next)`.

The explorer visits every reachable state once (depth-first, with a visited set) and checks every
transition. A violating transition is recorded with a trace and is not expanded. The graph is
acyclic (checked), so the explorer also computes the largest number of signatures on any run.

**Bounds** (the stated schedules), `(handles, attempts per handle)`:
- `(2, 2)`, `(2, 3)`, `(3, 2)` and `(3, 3)`;
- per run: at most 2 injected faults of any kind together, 1 restart per handle and 1 rollback
  attempt;
- delivering or dropping a request in flight is free.

**Results. Model-checked within bounds (simulator, exhaustive over the stated schedules)**, from
`cd "$(mktemp -d)" && nice -n 19 python3 -I verification/test_anchor_sim.py` on 2026-11-30:

| Schedule `(handles, attempts)` | Distinct states | Transitions | Terminal states | Most signatures on one run | Violations of S1 to S5 |
|---|---|---|---|---|---|
| (2, 2) | 6,495 | 24,572 | 388 | 3 | none |
| (2, 3) | 47,521 | 206,242 | 1,890 | 5 | none |
| (3, 2) | 147,880 | 739,590 | 3,024 | 4 | none |
| (3, 3) | 3,655,783 | 20,969,397 | 44,799 | 7 | none |

The whole suite (26 tests, every control on every schedule) took 539 s at `nice -n 19`; the
`(3, 3)` correct run alone took about 100 s with a peak resident memory of 867 MB. A quick listing of the counts:
`cd "$(mktemp -d)" && nice -n 19 python3 -I verification/anchor_sim --quick` (the `(2, 2)` schedule;
without `--quick`, all four).

Non-vacuity, checked by the tests on `(2, 2)`:
- all four outcomes occur;
- every fault kind occurs, and late deliveries and restarts occur;
- each of S1 to S5 is evaluated at least once.

Without faults, two handles with three attempts each sign at most five times, because the second
handle's first call is always stale.

**Crash-cut leftovers**, on `(2, 2)`. Each leftover is (`A_next` durably applied, request in
flight, a signature over `A_next`), recorded at the moment of the crash:
- K1 leaves `(no, yes, no)` or `(no, no, no)`;
- K2 leaves `(yes, no, no)` when P1 held, or `(no, no, no)` when the view was stale;
- K3 leaves `(yes, no, no)`.

These match §6. With control (c), K1 also leaves `(no, no, yes)`: a signature over an anchor that is
never committed.

**Negative controls.** Each must violate its intended property. The unmutated partner is the
correct configuration, which violates nothing.

Each cell gives the number of violating transitions of the intended property, then the distinct
states explored (violating transitions are not expanded, so a control explores fewer states).

| Control | Planted fault | Intended | (2, 2) | (2, 3) | (3, 2) | (3, 3) | Also violated |
|---|---|---|---|---|---|---|---|
| (a) | device without compare: a blind write checked only against the caller's own view, as the pinned `WitnessAnchor.advance` | S1 | 3,492; 3,775 | 12,252; 12,665 | 39,846; 22,666 | 133,560; 74,029 | S4 (same counts) |
| (b) | client treats `Uncertain` as success and signs `A_next` | S2 | 2,032; 4,795 | 11,980; 37,237 | 58,302; 106,624 | 1,093,758; 2,869,687 | S3 (2,920; 17,680; 73,620; 1,404,420) |
| (c) | client signs `A_next` when it sends the request, before the acknowledgement | S2 | 20; 1 | 20; 1 | 30; 1 | 30; 1 | — |
| (d) | device compares but accepts any `A_next` of the same generation, so a rollback attempt succeeds | S4 | 5,450; 3,329 | 64,306; 23,847 | 168,882; 74,137 | 6,945,843; 1,828,096 | — |
| (e) | client keeps going after `Uncertain`, taking `A_next` as its new expectation, with no reconciliation | S3 | 176; 7,603 | 4,604; 64,971 | 3,654; 171,898 | 365,598; 4,874,476 | — |
| (f) (added) | device applies the write and then reports `Unavailable` | S5 | 306; 5,749 | 1,878; 40,797 | 5,487; 136,057 | 107,223; 3,328,777 | — |

Control (c) is caught at the first call of every schedule. A signature made at send time precedes
any commit, so no run gets past it. That is why one state is explored. The crash-cut leftovers
above show the consequence that matters: a signature over an anchor that is never committed (K1
with the request dropped). In control (a), the tests also find runs where both handles receive
`Committed` at counter 1 (`forks_committed_at_one > 0`); the correct cell has none.

Control (a) violates S4 as well as S1. After the first handle's blind write, the second handle's
blind write keeps `c = 1`, a sideways move. Control (b) violates S3 as well as S2. Control (e)
violates S3 alone: its retries are signed only after a real `Committed`, so S2 holds, and the
compare keeps S1.

**The pinned reference, reproduced.** `ReferenceReproductionTest` loads the pinned runner read-only
through `verification/kernel_parity/reference_adapter.py`, which checks the sha256 pin. It opens two
`WitnessAnchor` handles on one fresh anchor file. Both `advance` calls return 1 (Measured, in the
test's own temporary directory). The file keeps the second handle's record, and the first handle
still holds its own. The simulator's `no_compare` device gives the same pair of counters; the `cas`
cell answers the second call `Rejected`.

**What the simulator is not.**
- It is not evidence about a device: DR-1 to DR-12 stay requirements.
- It is not a model of the pinned reference, beyond the two-handle reproduction.
- It is not a model of the record store outside the device (OD-1(b)): lost anchors are not counted.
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
| OD-2 | anchor faults and quarantine; failed verification at open; exit statuses | **Partly addressed** | Fixed by the ruling and applied here: `Uncertain` → quarantine (absorbing); `Unavailable` and `Rejected` → no signing (§4). Open: exit statuses; whether a `Mismatch` also quarantines or alerts; a failed open (lost anchor) against operator recovery |
| OD-3 | attestation (FA-6) | **Not addressed** | DR-9's read proof needs a device key; attestation of that key and the code is outside the interface |
| OD-4 | a quarantine marker in the device | **Not addressed** | There is no marker field. A marker could be a field of `α` inside `R`; not proposed here. DG-Q stays a mandatory gate either way (post-merge item 3) |
| OD-5 | parameter values | **Not addressed** | — |
| OD-6 | sequence in anchored mode | **Partly addressed** | `Committed` precedes AuthorizeReceipt and Sign. Whether the database row commit and barrier must also precede Sign is not decided |
| OD-7 | an anchor clock | **Partly addressed** | The interface has no time input (DR-10), matching REQ's proposal "no". The owner's decision on any future clock use stays open |
| OD-8 | retiring old keys | **Not addressed** | `AdvanceAnchor` never changes `g`; retirement belongs to re-enrolment and the roster act |
| OD-9 | two lost anchors in one set | **Not addressed** | — |
| OD-10 | compatibility of the anchored witness | **Partly addressed** | P3 keeps change 36's counter values for record writes. `quiet_done` inside `R` would shift them (§10). Receipt formats are not touched |
| OD-11 | threat-model scope | **Partly addressed** | §6 lists the faults in the model and those outside it. Physical and vendor attacks stay outside by REQ §4.2's proposal, which is not confirmed |
| OD-12 | virtual and firmware TPMs | **Partly addressed** | DR-3 and DR-4 state what such a device would have to meet. Admissibility is not decided |
| OD-13 | formal gates before M5 code | **Partly addressed** | This delivers the simulator and crash-cut tests that post-merge item 8 asks for "before any hardware binding". None of REQ's five candidate formal items is done here: G1 with the full model, the FA-1 refinement, the FA-2 stale-record scenario, the FA-5 power-loss action, a complete `an_f2_restore` |
| OD-14 | record binding under OD-1(b): FA-2a's discipline, or a device-held `(n, H(record))` committed atomically | **Not closed** | The interface has the shape of REQ's second option, a device-held `(c, R)` committed atomically by compare-and-advance. It does not close OD-14, for three reasons. The owner ruled that defining the interface does not close it. Whether any device offers DR-1 is unverified. Records outside the device, their crash window and the C1 stale-record replay are not modelled here. REQ's interim rule ("Until the owner decides, FA-2 is stated with FA-2a") stands |

## 12. Specification choices and concerns for the owner

Nothing here is decided.

- **SC-1.** `Rejected` carries a reason, `Mismatch` (the ruling's case) or `NotSuccessor` (P2 to
  P4 or the range failed). Both mean nothing changed and the request is never applied later.
- **SC-2.** `c_next = c_expected + 1`, stricter than the ruling's monotonicity.
- **SC-3.** `ReadAnchor` and `Provision` are needed beside `AdvanceAnchor`. A read is the only way to
  reconcile after `Rejected`, `Unavailable` or a restart.
- **SC-4.** `Unavailable` is defined as known not applied and never to be applied. An adapter that
  cannot know this must say `Uncertain`, which makes `Unavailable` rarer and quarantine more
  frequent.
- **SC-5.** A request in flight after `Uncertain` can land after reconciliation. Safety holds
  (Model-checked within bounds, simulator), and DR-7 is needed for finality.
- **SC-6.** Where `quiet_done` lives (§10).
- **SC-7.** Whether a future anchor layer should be built on `S_Q` (critic O1).
- **Consistency.** No internal inconsistency was found in the owner's semantics. The four outcomes,
  the quarantine rule and "uncertain is never success" are jointly satisfiable, and S1 to S5 hold in
  every explored state. No new security assumption beyond Assumption A was needed for S1 to S5:
  - DR-1 to DR-6 restate what a "trusted compare-and-advance" anchor that is never rolled back
    means;
  - DR-7 to DR-12 concern availability, binding and deployment.

  This is a bounded result. It is not a proof.
