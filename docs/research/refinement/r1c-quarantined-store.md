# R1c: refinement over the quarantined store

Research work package R1, continued (owner rating: Critical). Written 2026-11-29. R1c adds a layer
`S_Q` above `S_A` (R1, `r1-pure-witness.md`) that covers the merged store, gives `S_Q` an
executable form with tests, and states what the code discharges and what is left to deployment.
It changes no implementation file, no shared document and no recorded evidence.

**Register (2026-11-30).** Every R1, R2 and R3 obligation, with its current label, is tracked in
[`register.md`](register.md). R1.12 (§10 item 1 below) stays Open there; the fence-to-core
link is checked in `register.md` §3.

**Pins.**
- Rust: `kernel/woven-witness/src/store.rs` and `server.rs` at **`0e7d408`** (M2.1-02/03 fix).
  Line numbers below are for that tree. R1 itself is pinned at `2f4f9db`, and its line numbers
  stay those of that tree.
- Spec: `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md`:
  - §5, durability;
  - §12.3, health, quarantine, the marker and DG-Q;
  - §12.4, rows Q1–Q9;
  - §12.5, the normative sequence.
- Oracle: `verification/refinement/s_q.py` (this work), over `verification/refinement/s_a.py`
  (R1b, unchanged). Tests: `verification/refinement/test_s_a.py`, the classes `Quarantine*`.

**Revision 1 (2026-11-29).** This revision answers the review
`.superpowers/sdd/2026-11-29-m2-1-acceptance-closure/r1c-review.md`: CHANGES, with 0 Critical,
5 Important and 8 Minor. The reviewer re-derived Q-STABLE, Q-NOSIGN, L-H, I2″ and SEQ and found
them valid at `S_Q`. The changes concern modelling gaps and overclaiming:
- **I1.** `S_Q` now has the connection's open transaction `T` as state. The free input
  `query_in_tx` is gone. Two lemmas are added and proved at `S_Q`:
  - TX: `Healthy ⟹ T = none`, which was §5.3's Argued lemma;
  - Q0: every §12.3 trigger quarantines.

  The reviewer's mutant ("a failed `ROLLBACK` does not quarantine") is now control 7 and is
  caught. Control 9 makes the D3/m1 hazard of a read inside an open transaction visible as an `R`
  violation.
- **I2.** RQ.9 is split in two:
  - the one-step inclusion, (a)–(e);
  - a run-level simulation with the relation `X_A = D` and a one-request buffer. Its proof is
    written out (§4.8) and checked on every trace (`RUN_REFINE`).
- **I3.** A crash, or a power loss, between `COMMIT` and the barrier is now an `S_Q` step
  (S6f, S6g). The claim that a replay carries R without a barrier is re-checked on that path.
- **I4.** QUERY's read while quarantined is now **finding F1** at `0e7d408`, and M2.1 is fixing it.
  "Read-only" is withdrawn at the code. The fix is modelled by a flag.
- **I5.** The restart premise is attached wherever L-H, R-abs and I2″ are listed as Proved. The
  premise is O-REC under DG-Q, or the sticky assumption.
  - The §5.13 sentence no longer turns an `S_Q` lemma into a claim about the code.
  - The three stale spec §5 passages are listed (§9).
- **Minors** m1–m8 are answered where they apply, marked "(m*n*)".

**Status labels** are R1's: **Proved** means a complete written argument, given here, under the
stated assumptions. **Measured** means run and counted. **Argued** means a written argument,
tested, but not proved in full. **Open** means not yet established. Two levels are kept apart:
- *at `S_Q`*: a statement about the abstract machine of §2–§3, proved from its equations;
- *at the code*: the claim that `store.rs` and `server.rs` at `0e7d408` implement those equations.
  Every such claim is **Argued** by reading, with unit tests as evidence for particular scenarios.
  No claim at the code is Proved.

The random simulation of `S_Q` (§8) is a measurement **of the model**, not of the implementation,
and it is not exhaustive, so it is not model checking.

**The restart premise.** `start`'s equation `D := X` (§3.4) is what makes a restarted witness's
committed rows count as established, and the results below that rest on it say so. At the code,
the equation holds under R_power, plus one of two things when a fault was observed before the
restart:
- operator recovery (O-REC), with DG-Q preventing a start that skips it;
- the sticky-failure assumption (spec §5).

The phrase "with the restart premise" below means exactly this.

---

## 0. Status: before and after

**R1's obligations on the merged store.**

| # | Before R1c (R1 at `2f4f9db`) | After R1c revision 1 (merged store, `0e7d408`) |
|---|---|---|
| R1.1 | Initial state. **Proved** for an empty database; **Argued** for an existing one (D3) | Unchanged for `X`. A start also needs the marker to be absent, the synchronous readback to read `3`, and the startup barrier to succeed (§3.4). **Proved** at `S_Q`; **Argued** at the code (store.rs 537–567); **Measured** by `open_with_marker_refuses`, `empty_marker_refuses_start`, `startup_barrier_failure_refuses` and `readback_failure_quarantines` |
| R1.2–R1.4, R1.7, R1.8 | as R1 §0 | **Unchanged.** `S_Q` calls `T_A` without change |
| R1.5 | A rejection preserves state. **Proved**, under E1 and S-SQL | E1 is dropped. A rejection preserves `X` and `D` on every fault branch, but `H` may degrade and `T` may stay open. **Proved** at `S_Q` (§4.9); **Argued** at the code |
| R1.6a | **Proved** for the pure transition. On the merged store (T9) the bytes half held only when the store was certain or the barrier succeeded (m6) | Pure transition: **Proved**, unchanged. Merged store: **R1.6a-Q** (§4.9). A replay never changes `X` or `D`, and it emits exactly `receipt(k, v)` or no signed evidence. It emits the receipt iff `H = Healthy`, `poisoned ∉ φ`, and `BEGIN`, the `SELECT` and the first `ROLLBACK` succeed (m1). No barrier runs. **Proved** at `S_Q`; **Argued** at the code |
| R1.6b | **Argued** | Unchanged |
| R1.9 | Durable transaction. **Open** (R2) | **Open.** The store step, its fail-closed branches and the §12.5 order are Proved at `S_Q`. Durability is R_crash (measured in M2, not by R1c) and R_power (a deployment gate) |
| R1.10 | Crash and restart. **Open** (R2) | **Open.** `S_Q` adds crash, a crash or power loss between `COMMIT` and the barrier (I3), power loss, operator recovery and start. The SIGKILL matrix and cross-language restart remain R2 |
| R1.11 | Concurrency. **Open** (R3) | **Open.** §5.2 argues the per-step linearization (**Argued**), not real-time order |
| R1.12 | Fence composition. **Open** (R3) | **Open**, and first in §10 |
| I2″ | **Proved** at `S_A` | **Proved** over `S_Q` runs with crashes, and with honest power losses *with the restart premise* (§4.8, two proofs). **Measured (model):** generated runs with dishonest power losses break it |
| I5 | Order **Argued**; durability **Open** | R-abs (§4.7). **Proved** at `S_Q` *with the restart premise*. The `X` half is R_crash; the `D` half is R_power |

**New obligations of the merged store.**

| # | Obligation | Status | Where |
|---|---|---|---|
| RQ.1 | `α_Q` is well defined at quiescent points. The store's critical sections linearize its steps. Every crash point inside a critical section maps to an `S_Q` behaviour | **Argued** | §5 |
| RQ.2 | **Q-STABLE.** `Quarantined(w, t) ⟹ ∀ t′ ≥ t: Quarantined(w, t′)` within a process, with the first reason kept | **Proved** at `S_Q`. **Argued** at the code. **Measured** by the lib tests | §4.1, §6 |
| RQ.3 | **Q-NOSIGN.** No signature is computed at or after the quarantine transition | **Proved** at `S_Q`. **Argued** at the code (the mutex argument) | §4.2, §6 |
| RQ.4 | **Q-NOWRITE.** While quarantined, ADVANCE runs no statement, and nothing changes `X` or `D`. QUERY signs nothing | **Proved** at `S_Q`. At the code, ADVANCE is **Argued** and **Measured** by `quarantined_advance_writes_nothing`. **QUERY at the code: finding F1.** At `0e7d408` a quarantined QUERY runs `read_row` (store.rs 716) with no health test. With a hot journal, SQLite may roll back on that read, which writes to the faulted storage. It is not read-only; M2.1 Task 3 is fixing it | §4.3, §9 |
| RQ.5 | **Q-RESTART.** A start with the marker present does not run (exit 3) | **Proved** at `S_Q`. **Argued** at the code. **Measured** by the lib tests | §4.4 |
| RQ.6 | **RA.** No process runs healthy after an observed fault unless an operator has recovered it | **Open: deployment gate DG-Q.** Not discharged by code. `S_Q` gives a counterexample without DG-Q | §4.4, §7 |
| RQ.7 | **SEQ.** CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit (§12.5), with the replay and QUERY forms | **Proved** at `S_Q`. **Argued** at the code | §4.5 |
| RQ.8 | **L-H** (`Healthy ⟹ X = D`) and **R-abs** (a signed `(k, u)` is committed and established) | **Proved** at `S_Q` *with the restart premise*. `D` means R_power, which is **Open** (a deployment gate) | §4.6, §4.7 |
| RQ.9a | **One-step inclusion** (a)–(e): `X′ ∈ {X, X₂}`; an answer other than `T_A`'s is unsigned; a receipt is `T_A`'s | **Proved** at `S_Q`. **Argued** at the code | §4.8 |
| RQ.9b | **Run-level simulation.** For every `S_Q` run without `ploss⁻` there is an `S_A` run over a subsequence of its requests, in order, with `X_A = D` after every event, which emits every receipt the `S_Q` run signs | **Proved** at `S_Q` (§4.8), taking `start`'s `D := X` as an equation, so *with the restart premise* at the code. **Measured (model)** by `RUN_REFINE` on every generated trace | §4.8 |
| RQ.10 | I2″ over `S_Q` runs | **Proved** at `S_Q`: crashes need R_crash; power losses need R_power and *the restart premise*. **Measured (model)**: generated dishonest power losses break it | §4.8 |
| RQ.11 | **R1.6a-Q** | **Proved** at `S_Q`. **Argued** at the code | §4.9 |
| RQ.12 | **TX.** A healthy store has no open transaction. **Q0.** Every §12.3 trigger that a healthy store observes quarantines it | **Proved** at `S_Q`. **Argued** at the code (§5.3) | §4.10 |

**Findings** (code that disagrees with the equations or with the stated intent):
- **F1, at `0e7d408`:** QUERY's database read while quarantined (RQ.4, §9 note 1). M2.1 Task 3 is
  fixing it, with a health test before any read. The fix is modelled by
  `s_q.QUERY_HEALTH_FIRST`, and with it on no quarantined QUERY reads (§8).
- No other finding. The notes in §9 record stale spec and maths text and a test-design result:
  under an ideal DG-Q the marker is redundant.

---

## 1. Why a layer, and not a change to `S_A`

`S_A` is the pure witness of R1: one step, storage that never fails (E1), no crash (E4). The merged
store adds three things `S_A` does not have:
- **failure**, which turns a step `S_A` would answer into silence or `storage_error`;
- **state that outlives a step**: health, and an open transaction;
- **process events**: start, crash, power loss and operator recovery. `H` and `T` are lost across
  them; `M` is not.

`S_Q` keeps `T_A` as the decision and puts the store around it, so R1.2–R1.4, R1.7 and R1.8 carry
over unchanged. The refinement question becomes one of inclusion and simulation:
- **at one step**, everything `S_Q` signs is what `T_A` signs from the same `X` (RQ.9a);
- **over a run**, there is an `S_A` run whose state is the established image `D` and which emits
  every receipt the `S_Q` run signs (RQ.9b).

---

## 2. `S_Q`: state, inputs, observations

### 2.1 State

`Σ_Q = (X, D, H, T, M, F, ε, Π)`:
- `X : KeyId → V ∪ {⊥}`, the **committed** watermarks: `S_A`'s state.
- `D : KeyId → V ∪ {⊥}`, the **durably established** image: what a power loss leaves when R_power
  holds (§7). `D` is a ghost; no code computes it.
- `H ∈ {off, Healthy} ∪ {Quarantined(r)}`, with `r` one of:
  - `startup_barrier`, `barrier`, `commit`, `rollback`;
  - `query_in_transaction`, `readback`, `poisoned`

  (store.rs 128–160).
- `T ∈ {none} ∪ (KeyId ⇀ V)`: the shared connection's open transaction, given by the writes it
  holds, uncommitted. `none` is autocommit (I1).
- `M ∈ 𝔹`: the marker `<db_path>.quarantined` is present. The oracle also tracks whether it was
  fsynced (m4).
- `F ∈ 𝔹`, a ghost: a quarantine was observed (the stderr line or exit 3) and no operator has
  recovered since. DG-Q acts on it.
- `ε`, the process instance, and `Π`, the signed lines not yet handed to `send_all`.

The oracle also keeps, per key, the history of established values, for `ploss⁻` only.

The initial state is `(X₀, X₀, off, none, false, false, 0, ε)`, or an existing database with
`D = X` (D3).

### 2.2 Inputs

**`req(k, f, φ)`** is a request on a running process. `φ` is the set of storage faults it meets.
A fault fires only if the step reaches the operation it names:

| Fault | Meaning |
|---|---|
| `poisoned` | the store mutex is found poisoned (unwind builds only) |
| `begin` | `BEGIN IMMEDIATE` fails |
| `read` | the `SELECT` fails |
| `insert` | the `INSERT` fails |
| `commit = applied \| not_applied` | `COMMIT` errs, after or before its commit point |
| `crash_after_commit` | the process dies after `COMMIT` returns and before the barrier (I3) |
| `ploss_after_commit = keep \| lose` | a power loss at the same point; under R_power the unestablished write survives or not (I3) |
| `barrier` | the directory sync fails |
| `rollback = 1 \| always` | the first `ROLLBACK` fails and a retry would succeed, or every attempt fails |
| `marker = true \| partial` | the marker is not created; or it is created, but its write or sync fails (m4) |

There is no QUERY-in-transaction fault any more: whether QUERY finds a transaction open is the
state `T` (I1).

**The other inputs:**
- `emit`, `crash` and `recover`;
- `ploss(keep)`, a power loss under R_power;
- `ploss⁻`, a power loss that violates R_power;
- `start(ψ, dgq)`, with startup faults `ψ ⊆ {readback, startup_barrier, marker}`.

### 2.3 Observations

The observations are `S_A`'s, plus three things:
- `refusal(storage_error)` (H14);
- the emission of a signed line, as a separate event (`O_transport`). Spec §12.3 permits a line
  signed before the transition to be emitted after it;
- "no answer", when the process dies inside the step. The oracle records it as silence.

---

## 3. `T_Q`: the guarded equations

### 3.1 Notation

- `(X₂, g, o) = T_A(X, k, f)`.
- `StoreGuards = {W1, W2, N1, N2, P1, G6}`.

**`quarantine(r)`.** If `H = Healthy`, or `H = off` during a start:
- `H := Quarantined(r)`;
- the marker: if `M` already holds, it counts as persisted. Otherwise, on no marker fault, `M :=
  true` (fsynced); on `partial`, `M := true` (not fsynced, and reported not persisted); on `true`,
  `M` stays false;
- `F := true`.

Otherwise nothing changes: the first reason stays.

**The other helpers.**
- `Auth` is granted iff `H = Healthy`.
- `Sign(k, u)` appends `L(k, u)` to `Π`.
- `Fail_a` is `ROLLBACK` attempt `a`:
  - it fails iff `φ.rollback = always`, or `φ.rollback = 1 ∧ a = 0`;
  - on failure the answer is silence and `T` stays open;
  - on success the answer is `storage_error` and `T := none`;
  - it does not quarantine.
- `FC_a` is `Fail_a`, plus `quarantine(rollback)` if `Fail_a` answered silence.

`X′ = X`, `D′ = D`, `H′ = H` and `T′ = T` unless a row says otherwise.

### 3.2 A request, `H ≠ off`

| Row | Condition | Effect | Answer |
|---|---|---|---|
| S0 | `g ∉ StoreGuards` (G0–G5.2, G7) | none, in either health | `o` |
| S1 | `g ∈ StoreGuards`, `poisoned ∈ φ` | `quarantine(poisoned)`, then continue | |
| S2 | `g ∈ {W1, W2, N1, N2, P1}`, `H ≠ Healthy` | no statement | silence |
| S3 | ADVANCE, `begin ∈ φ` or `T ≠ none` (no nested transaction) | none (H10) | silence |
| S4 | ADVANCE, `T := {}` (`BEGIN`), then `read` | `FC₀` | `FC₀` |
| S5 | `g ∈ {N1, N2, P1}`, `ROLLBACK` attempt 0 fails | `quarantine(rollback)`, then `FC₁` | `FC₁` |
| S5′ | `g ∈ {N1, N2}`, `ROLLBACK` ok | `T := none` | `o` |
| S5″ | `g = P1`, `ROLLBACK` ok | `T := none`; `Auth`; `Sign(k, X(k))` | `o = receipt(k, X(k))` |
| S6a | `g ∈ {W1, W2}`, `insert` | `FC₀` | `FC₀` |
| S6b | `INSERT` (`T := {k ↦ r}`), `commit = applied` | `X′ = X₂`, `T := none`; `quarantine(commit)` | storage_error |
| S6c | `INSERT`, `commit = not_applied` | `Fail₀` (on failure `T` keeps `{k ↦ r}`, H14); `quarantine(commit)` | `Fail₀` |
| S6d | `COMMIT` ok, `barrier` | `X′ = X₂`, `T := none`; `quarantine(barrier)` | storage_error |
| S6e | `COMMIT` ok, barrier ok | `X′ = X₂`, `D′(k) = X₂(k)`, `T := none`; `Auth`; `Sign(k, X₂(k))` | `o` |
| S6f | `COMMIT` ok, `crash_after_commit` | `X′ = X₂`, `T := none`, `H := off`, `Π := ε`; `D`, `F` and `M` unchanged | none |
| S6g | `COMMIT` ok, `ploss_after_commit = keep \| lose` | `X′ = X₂` (keep) or `X` (lose), then `D′ := X′`, `H := off`, `Π := ε`, `T := none` | none |
| S7a | `g = G6`, `T ≠ none` | `quarantine(query_in_transaction)` | silence |
| S7b | `g = G6`, `read` | none (H16) | silence |
| S7c | `g = G6`, otherwise | a `SELECT` of `(X ⊕ T)(k)`, where `T = none` here (TX); `Auth`; if granted, `Sign(k, X(k) ?: N₀)` | `o` if granted, else silence |

**About S7c's `SELECT`.** In `S_Q` it changes no component. At the code it is not read-only in
general (F1, §9): a hot journal is rolled back on read. That rollback is why `α_Q`'s `X` is defined
after hot-journal recovery (§5.1).

**About `Auth` in S5″ and S6e (m6).** It is redundant there, given S2. For QUERY (S7c), `Auth` is
the only health test at `0e7d408`; control 8 removes it alone.

### 3.3 Emission

`emit` takes `Π = l · Π′` and hands `l` to `send_all`. Nothing else changes.

### 3.4 Process events

- **`crash`.** `H := off`, `Π := ε`, `T := none`. `X`, `D`, `M` and `F` are kept (R_crash). An
  open transaction is never committed: SQLite rolls it back when the connection closes or at the
  next open.
- **`ploss(keep)`** (R_power):
  - `H := off`, `Π := ε`, `T := none`;
  - `X′(k) = X(k)` if `X(k) = D(k)` or `keep`, else `D(k)`;
  - `D′ := X′`;
  - a fsynced marker is kept. A marker that was created but not fsynced survives iff `keep`.
- **`ploss⁻`** (R_power violated): each key reverts to the established value before its newest
  one.
- **`recover`**, with `H = off`: `M := false` and `F := false`.
- **`start(ψ, dgq)`**, with `H = off`:
  1. if `dgq ∧ F`: nothing (DG-Q);
  2. otherwise `ε := ε + 1`, and then:
     - if `M`: exit 3 (store.rs 540–544);
     - if `ψ` holds readback: `quarantine(readback)`, then exit 3 (523–524, 545–550);
     - if `ψ` holds `startup_barrier`: `quarantine(startup_barrier)`, then exit 3 (561–565);
     - otherwise `H := Healthy` and **`D := X`**. That equation is the restart premise (header).

---

## 4. Invariants and proofs at `S_Q`

**Lemma 0.**
- `H := Healthy` occurs only in `start`.
- `H := off` occurs only in `crash`, the two power losses, S6f, S6g and an exit 3.
- Every other write of `H` is `quarantine(r)`, which changes `H` only from `Healthy`, or from `off`
  inside a start.

*Proof.* By inspection of §3.2–§3.4. ∎

A **process** runs from a start that sets `H` to anything other than `off`, to the next `H := off`.

### 4.1 Q-STABLE (RQ.2). Proved at `S_Q`

Within a process, once `H = Quarantined(r)`, then `H = Quarantined(r)` until the process ends.

*Proof.* By Lemma 0, inside a process only `quarantine` writes `H`, and it is a no-op unless
`H = Healthy`. S6f and S6g are reachable only from `Healthy`, and they end the process. ∎

### 4.2 Q-NOSIGN (RQ.3). Proved at `S_Q`

Within a process, no `Sign` occurs at or after the first `quarantine` event.

*Proof.*
- `Sign` occurs only in S5″, S6e and S7c, each time right after a granted `Auth`. So
  `H = Healthy` at that point, and no row writes `H` between `Auth` and `Sign`.
- If a `quarantine` event came earlier in the process, `H ≠ Healthy` by Q-STABLE.
- Inside a step, the rows that quarantine have no `Auth` after the quarantine: S1, S4, S5,
  S6a–S6d and S7a. The exception is S1, which continues into S2, or into S7a, S7b or a denied
  S7c. ∎

A line signed before the transition may be emitted after it. That is permitted (§12.3), and the
model shows it 1,426 times (§8).

### 4.3 Q-NOWRITE (RQ.4). Proved at `S_Q`

A request with `H = Quarantined(·)` leaves `X` and `D` unchanged.
- An ADVANCE runs no statement (S2).
- A QUERY runs one `SELECT` (S7c), or none (S7a, S7b), and signs nothing.
- A store-free guard does not touch the store (S0).

*Proof.* Only these rows, and S1, are reachable with `H ≠ Healthy`. None of them assigns `X` or
`D`. ∎

At the code, the QUERY part differs (F1, §9 note 1).

### 4.4 Q-RESTART (RQ.5), Proved at `S_Q`; RA (RQ.6), Open (DG-Q)

**Q-RESTART.** A `start` with `M = true` does not set `H := Healthy`.

*Proof.* Row 2 of `start` tests `M` first. ∎

**RA.** A `start` that sets `H := Healthy` has `F = false`.
- *With `dgq`*, it holds by row 1 of `start`, which restates DG-Q.
- *Without `dgq`*, it holds **if** `M ⊇ F` at every start (m5): that is, if every marker since the
  last recovery is present. This is sufficient but not necessary, because a start with `F ∧ ¬M`
  and a startup fault quarantines instead of running.
- A marker counts as present when it was persisted, or only created (`partial`, m4).
- The counterexample (`test_marker_not_persisted_needs_dgq`):
  1. `req` with `φ = {barrier, marker}`;
  2. `crash`;
  3. `start(∅, dgq = false)`, which gives `H = Healthy` with `F = true`.

So **RA is not a code property**. It is DG-Q (§7).

### 4.5 SEQ (RQ.7). Proved at `S_Q`

Each `Sign` is preceded in its step by:
- **a write (S6e):** `COMMIT` ok, then barrier ok, then a granted `Auth`;
- **a replay (S5″):** `ROLLBACK` ok, then a granted `Auth`;
- **a QUERY (S7c):** a granted `Auth`.

Every `emit` comes later, as a separate event. S6f and S6g sign nothing.

*Proof.* These are the rows' event orders, and `emit` is a separate input. ∎

### 4.6 L-H (RQ.8). Proved at `S_Q`, with the restart premise

If `H = Healthy`, then `X = D`.

*Proof.* By induction over the run.
- `start` sets `H := Healthy` and `D := X` together.
- While healthy, `X` changes only in S6b, S6d, S6e, S6f and S6g:
  - S6e sets `D′(k) = X′(k)`;
  - S6b and S6d quarantine in the same step;
  - S6f and S6g end the process.
- Process events end the process. ∎

**The new path (I3), S6f.** It is the case the startup barrier exists for (store.rs 559–560):
- the process dies with `X(k) = X₂(k) ≠ D(k)`, no answer, and `F` and `M` unchanged;
- DG-Q does not block the restart (no fault was observed);
- the next `start` sets `D := X`, so L-H holds on restart, and a replay of `X₂(k)` then signs it
  with R-abs intact (`test_crash_between_commit_and_barrier`);
- at the code, the startup barrier's success establishes the row under R_power alone. No fault was
  observed, so neither O-REC nor the sticky assumption is needed, apart from R_power's errseq
  residual.

So "a replay without a barrier carries R" holds on this path, with the restart premise reduced to
R_power.

### 4.7 R-abs (RQ.8, restating I5). Proved at `S_Q`, with the restart premise

If `Sign(k, u)` occurs, then `X(k) = D(k) = u` for `u ∈ V`, and `X(k) = D(k) = ⊥` for `u = N₀`.

*Proof.*
- **S6e:** `X′(k) = D′(k) = u`.
- **S5″ and S7c:** the step was authorized, so `H = Healthy`. Then L-H gives `X = D`, and TX
  (§4.10) gives `T = none`, so the value read is `X(k)`. ∎

**The two halves.**
- `X(k) = u` is invariant R's R_crash form (S-SQL; M2's SIGKILL matrix, not R1c).
- `D(k) = u` is the R_power form, and it holds after a restart only with the restart premise.

**Control 9** removes TX's two defences: the rollback and commit quarantines, and QUERY's
autocommit test. A healthy QUERY then reads the uncommitted write that H14 left in `T`, and signs
it, which violates R (§8).

### 4.8 Theorem Q (RQ.9a, RQ.9b) and I2″ (RQ.10). Proved at `S_Q`

**RQ.9a, one-step fail-closed inclusion.** Let `H ≠ off` and `(X₂, g, o) = T_A(X, k, f)`, and let
`req(k, f, φ)` give `(X′, o′)`. Then:
- (a) `X′ ∈ {X, X₂}`;
- (b) `o′ = o`, or `o′` is silence, `storage_error` or no answer, and then the step signs nothing;
- (c) if `o′` is a receipt, then `o′ = o` and `X′ = X₂`;
- (d) if `H = Healthy`, `T = none` and no fault fires, then `(X′, o′) = (X₂, o)`;
- (e) if `g ∉ StoreGuards`, then `(X′, o′, H′) = (X, o, H)`.

*Proof.* By cases on §3.2's rows.
- S0 gives (e).
- S2–S5, S6a, S6c and S7a–b keep `X` and sign nothing.
- S6b and S6d set `X₂` and answer `storage_error`. S6f and S6g set `X₂` or `X`, with no answer.
- S5′, S5″, S6e and S7c (granted) give `T_A`'s answer and state.
- With no fault and `T = none`, only those last four are reachable from `Healthy`. ∎

**RQ.9b, the run-level simulation (I2).** Let `ρ` be a finite `S_Q` run, from a state with
`X = D`, with any inputs except `ploss⁻`. Build `α` and `X_A` by scanning `ρ`. Start with
`X_A := D` and an empty buffer `s`:
1. a request that signs: `α` takes it from `X_A`;
2. a request with `X′ ≠ X` and `D′ = X′` (S6g with `keep`): `α` takes it;
3. a request with `X′ ≠ X` and `D′ = D` (S6b, S6d, S6f): `s := (k, f)`, and `α` waits;
4. a `start` or `ploss` that changes `D`: `α` takes `s`, and `s := ∅`. A `ploss` that leaves `D`:
   `s := ∅`;
5. any other event: `α` stutters.

Then:
- **(i)** `α` is an `S_A` run over a subsequence of `ρ`'s requests, in `ρ`'s order;
- **(ii)** `X_A = D` after every event of `ρ`;
- **(iii)** every receipt signed in `ρ` is emitted by `α` at the same request, with the same
  `(k, u)`, so the same bytes;
- **(iv)** `s ≠ ∅ ⟹ H ≠ Healthy`.

*Proof.* By induction over `ρ`. First a fact:

**F1 (one unconfirmed write).** `X ≠ D` arises only by S6b, S6d or S6f. Each runs from
`H = Healthy`, so `X = D` before it (L-H), and each leaves `H ≠ Healthy`. Until the next start or
power loss nothing changes `X` (Q-NOWRITE) or `D`. That `start` or `ploss` sets `D := X′`. So at
most one key differs, by one W1/W2 step, and `s` is that step's request.

Then each case:
- **Case 1.** The step was authorized, so `H = Healthy`. By (iv) `s = ∅`, and by (ii) and L-H,
  `X_A = D = X`. By RQ.9a (c), `S_Q`'s receipt is `T_A(X, k, f)`'s, which is what `α`'s step from
  `X_A` emits. Afterwards, `X_A′ = X₂ = X′ = D′`: S6e sets `D`, and P1 and G6 change nothing.
- **Case 2.** The step runs from `Healthy`, so `X_A = X = D`. `α`'s step gives `X₂ = X′ = D′`.
- **Case 3.** `X_A` and `D` are unchanged, and `H′ ≠ Healthy`. Since `D` does not change until
  `s` is resolved, `T_A(D, s)` later gives the same `X₂ = X′`.
- **Case 4, `start` with `D′ = X ≠ D`.** By F1, `X = T_A(D, s).X₂`, so `α` taking `s` gives
  `X_A′ = D′`.
  - `α` took no step between `s`'s request and this point: nothing signs while `H ≠ Healthy`
    (Q-NOSIGN) or while `H = off`, and no write is confirmed. So the order in (i) is kept.
  - With `s = ∅`, F1 gives `X = D`, so `D′ = D`.
- **Case 4, `ploss`.** `X′ ∈ {X, D}` per key. A kept `X` is handled as for `start`. A lost one
  gives `D′ = D`, and `s` is dropped, never taken by `α`.
- **Case 5.** Neither `X_A` nor `D` changes. A start that fails leaves `D`. ∎

**I2″ over `S_Q` runs (RQ.10).** Two signed `(k, u₁)` and `(k, u₂)` in `ρ`, with `u₁, u₂ ∈ V`
and equal `(h, s)`, have `u₁ = u₂`. This holds for runs from `X₀`, or from a database whose rows
were all receipted (D3; R1 §4, m10).
- *First proof:* by (iii), both are receipts of the `S_A` run `α`, so R1 §4's I2″ applies.
- *Second proof:* the original D-monotonicity argument:
  - **(P1)** `X(k)` equals `D(k)` or is a W1/W2 successor of it;
  - **(P2)** each change of `D(k)` is to a W1/W2 successor of its previous value.

  Both hold by F1. Then R-abs gives `D_{t₁}(k) = u₁` and `D_{t₂}(k) = u₂`, and monotone change
  forces `u₁ = u₂`.
- Without power loss, `X` is never reverted, and the same argument works with `X` in place of `D`
  (R_crash only).

**What these proofs take as given.**
- `start`'s `D := X`, an equation of `S_Q`. At the code it is the restart premise.
- The honest power-loss equation, which is R_power.

**The checks.**
- `ploss⁻` breaks (ii) and P2. The scenario `test_dishonest_power_loss_breaks_receipt_uniqueness`
  and 400 generated runs with every power loss dishonest (m2) both show it: `RUN_REFINE` 987,
  `I2pp` 1,531, and never before the first `ploss⁻`.
- The checker builds `α` from the records exactly as above (`RUN_REFINE`). On every honest
  generated trace it finds (ii), (iii) and (iv) hold.

### 4.9 R1.6a-Q (RQ.11), and R1.5. Proved at `S_Q`

Let `H ≠ off` and `X(k) = v ≠ ⊥`, with an in-domain ADVANCE whose storable `r = v` (`T_A` takes P1).
- **(i)** `X′ = X` and `D′ = D` on every branch.
- **(ii)** `o′ ∈ {receipt(k, v), refusal(storage_error), silence}`. A receipt carries exactly
  `(B(k, v), σ(k, v))` and `L(k, v)`. Every other answer carries no signed evidence (m1).
- **(iii)** `o′ = receipt(k, v)` iff `H = Healthy`, `poisoned ∉ φ`, `T = none`, and `BEGIN`, the
  `SELECT` and `ROLLBACK` attempt 0 all succeed. No barrier runs, and R-abs holds by L-H.
- **(iv)** `H′ = H`, except for `Quarantined(rollback)` (S4 or S5 with a failed `ROLLBACK`) and
  `Quarantined(poisoned)`. `T′` stays open after a failed `ROLLBACK`.

*Proof.* The P1 path is S1, then S2, S3, S4, S5 or S5″. None assigns `X` or `D`, and only S5″
signs `X(k) = v`. ∎

**R1.5 restated.** A rejection leaves `X` and `D` unchanged on every branch. `H` and `T` may
degrade, as in (iv).

**R1 §3.6 (m6).** At `0e7d408` there is no `u` flag, and a replay runs no barrier. The bytes half of
R1.6a holds whenever a receipt is emitted; whether one is emitted is (iii).

### 4.10 TX and Q0 (RQ.12). Proved at `S_Q`

**TX.** After every step, `H = Healthy ⟹ T = none`.

*Proof.*
- `T` is set to `{}` at `BEGIN` and to `{k ↦ r}` at `INSERT`, inside a step.
- Every row then ends with `T := none` (`COMMIT` ok, applied, or a successful `ROLLBACK`), or with
  `T` open after a failed `ROLLBACK`.
- Each row where a `ROLLBACK` fails quarantines in the same step:
  - S4 and S6a, through `FC₀`;
  - S5, by its first `quarantine`;
  - S6c, through `quarantine(commit)`.
- Process events set `T := none`. ∎

**Q0.** Each §12.3 trigger a request observes, on a healthy store, quarantines it in the same step.
The triggers are a failed barrier, a `COMMIT` error, a failed `ROLLBACK`, QUERY in a transaction,
and poisoning.

*Proof.* These are the rows' effects. ∎

**Consequence.** S7a is unreachable from `Healthy`. In the generated runs, QUERY meets an open
transaction 719 times, always already quarantined, and `query_in_transaction` is never the first
reason. That is why the code's test at 712 is a second defence.

**Control 7, the reviewer's mutant** ("a failed `ROLLBACK` does not quarantine"), breaks TX 752
times and Q0 303 times. It does not break R. A healthy store with `T` open still signs nothing
wrong: an ADVANCE fails at `BEGIN` (S3), and QUERY quarantines at S7a. So the rollback quarantine
is one of three defences against a read inside an open transaction:
1. the quarantine itself;
2. QUERY's autocommit test;
3. the nested `BEGIN` failing.

Only removing them together breaks R (control 9). The rollback quarantine remains required by
§12.3, which is Q0.

---

## 5. The abstraction function `α_Q` (RQ.1). Argued

### 5.1 The components

The state is read at a **quiescent point**: the store mutex is free. A connection thread may hold
a signed line it has not sent.

| `S_Q` | Implementation (at `0e7d408`) |
|---|---|
| `X` | `α_R` (R1 §2.1) applied to the **committed** database: what a fresh connection reads, or the next open sees after hot-journal recovery |
| `T` | `none` iff `conn.is_autocommit()`. Otherwise the writes of the open transaction: none after a failed `SELECT`, `ROLLBACK` or `INSERT` (statement atomicity, S-SQL), or `{k ↦ r}` after a `COMMIT` error whose `ROLLBACK` failed (H14) |
| `H` | `off` if no process runs, before `Store::open` returns, or after an exit 3. Otherwise `Guarded.health` (334–338), with the reasons mapped one to one (147–160). The readback quarantine happens before a `Store` exists (545–550), and it maps to `Quarantined(readback)`, then `off` |
| `M` | `symlink_metadata(<db_path>.quarantined)` is not `NotFound` (540–544). A marker that was created but not written or synced (m4; 459–465) counts: the file exists |
| `Π` | lines returned by `permit.sign` and not yet passed to `send_all` (m3): QUERY 168–169 to 190; a write 179 to 182; **a replay 185 (`sign_receipt`, 196–199) to 190** |
| `ε` | the process instance |
| `D`, `F` | ghosts: the state that survives a power loss under R_power; and the deployment's knowledge of an unrecovered quarantine, from the stderr line (477) or an exit 3 (main.rs 79–80) |

**How faults map:**
- `poisoned`: 575–581. Unwind builds only; release aborts, which is `crash`.
- `begin`: 644. It also fails while `T` is open (nested `BEGIN`).
- `read`: 648 and 716.
- `insert`: 665–672.
- `commit`: 299–307.
- `barrier`: 309–312.
- `rollback`: 351–356 and 606–612.
- `marker`: 457–471. `true` means the `create_new` fails; `partial` means the write or `sync_all`
  fails after the create.
- Startup faults: 523–524 and 561–565.
- `Tx::drop` with a failing `ROLLBACK` (241–242) quarantines with reason `rollback`. It is
  reachable only on an unwind.

### 5.2 Linearization, and crashes inside a critical section (I3)

**Linearization points:**
- a store step (S1–S7) is one critical section of the store mutex, from `self.lock()` (641, 711)
  to the guard's release;
- a store-free step is `classify` (server.rs 161);
- `emit` is `send_all`.

This rests on three facts:
- **L1:** `conn` and `health` are reachable only through the guard (334–342; no `unsafe`);
- **L2:** a store guard's branch is decided inside the critical section from the row read there
  (648–650, 716);
- **L3:** `std::sync::Mutex` gives mutual exclusion and happens-before.

**A crash inside a critical section** (Argued under S-SQL and R_crash). Each point maps to an `S_Q`
behaviour:

| Where the crash lands | Maps to |
|---|---|
| before `COMMIT` reaches its commit point | a request that changed nothing (the open transaction is rolled back at the next open), then `crash` |
| inside `COMMIT`, past its commit point | S6f |
| after `COMMIT` returns, before the barrier (299–309) | S6f, or S6g for a power loss |
| after the barrier, before the line is sent | S6e, then `crash`: the line is lost, and the converse of R is not required |

The same holds for an honest power loss, with `keep` choosing the outcome.

This linearizes the store steps. It is not R1.11: real-time order (spec §12.6) is R3.

### 5.3 TX at the code (Argued)

Each code path that leaves a transaction open does so after a failed `ROLLBACK`, and each such
path quarantines:
- `fail_closed` (615–621);
- `rollback` (606–612);
- `Tx::drop` (241–242);
- `quarantine(Commit)` after `fail` (303–304).

This is TX (§4.10), read from the code. Two defences back it up: QUERY's test at 712, and SQLite's
refusal of a nested `BEGIN` (644).

---

## 6. Correspondence at the code, row by row. Argued

Scenario evidence comes from unit tests. The 25 `store::` lib tests passed under
`cargo test --locked --offline -p woven-witness --lib store::`, run 2026-11-29 for R1c at
`0e7d408` on a clean `kernel/`. Revision 1 did not re-run them: `kernel/` now has uncommitted work
by another task.

| `S_Q` row | `0e7d408` | Evidence |
|---|---|---|
| S0 | server.rs 161–165 | `tests/server.rs`, not run by R1c |
| S1 | store.rs 575–581 | `poisoned_lock_quarantines` |
| S2 | 642 (`guard:quarantine_before_begin`) | `quarantined_advance_writes_nothing`, `replay_after_fault_is_silent`, `other_key_after_fault_is_silent` |
| S3 | 644–646 | `tests/store.rs` `begin_busy_is_silence`, not run |
| S4, S6a | 648, 665–672, `fail_closed` 615–621 | `tests/store.rs` `write_failure_is_storage_error`, not run |
| S5–S5″ | 677–689, `rollback` 606–612, the replay permit 684 | `failed_rollback_quarantines_advance_and_query` |
| S6b, S6c | 299–307 | `commit_error_quarantines` |
| S6d | 309–312 | `barrier_failure_quarantines_for_life`, `marker_written_on_quarantine` |
| S6e | 299 → 309 → 313 → 599 → server.rs 179 → 198 → store.rs 274 → server.rs 182 | `permit_holds_mutex_while_signing` |
| S6f, S6g | 299–309 (a SIGKILL or power loss between them); the startup barrier 559–565 | the crash suite (M2 §7, C-series), being updated by another task; not run by R1c |
| S7a–c | 710–718. **F1:** 716 runs with no health test | `query_refuses_inside_an_open_transaction`, `query_after_concurrent_fault_is_silent` |
| `quarantine` | `quarantine_guarded` 486–492, `report_quarantine` 475–481 | `quarantine_lines_are_exact_and_printed_once`, `marker_write_failure_keeps_quarantine`, `failing_stderr_cannot_prevent_the_marker` |
| `start` | `open_with` 537–567; main.rs 79–80 | `open_with_marker_refuses`, `empty_marker_refuses_start`, `startup_barrier_failure_refuses`, `readback_failure_quarantines` |

**Q-STABLE at the code.** `health` is assigned only at 555, as `Healthy` once per process, and at
490, as `Quarantined` and only from `Healthy`.

**Q-NOSIGN at the code.**
- **The facts:**
  - (a) the only signature sites are server.rs 168 and 198, both inside `SigningPermit::sign`
    (271–275);
  - (b) a permit is built only in `authorize` (601), after 599, while the guard is held;
  - (c) the permit owns the guard until it is dropped;
  - (d) L1 and L3;
  - (e) the closures passed to `sign` do not touch the store.
- **The argument.** Let `C_s` be a critical section that signs, and `C_q` the one that sets
  `Quarantined`. `C_s` reads `Healthy` at 599 and does not write `health` afterwards, so
  `C_s ≠ C_q`. If `C_q` came before `C_s`, 599 would have read `Quarantined`. So `C_s` precedes
  `C_q`.

---

## 7. What relies on DG-Q, O-REC and R_power

- **DG-Q** (spec §12.3): no automatic restart of a witness that logged `quarantined:` or exited 3.
  Not discharged by code.
- **O-REC**: the operator recovery contract (diagnosis, `integrity_check`, reconciliation). Prose
  only.
- **R_power** (spec §5; maths §5.13), which assumes:
  - an honest `fsync` on file and directory;
  - ext4 or xfs;
  - the unix VFS;
  - no ignored directory-sync error on SQLite's own descriptor (the errseq residual);
  - physical qualification.

  Not discharged by code.
- **The sticky assumption** (spec §5): after an observed directory-sync failure, the filesystem
  keeps failing until it is repaired.

| Obligation | DG-Q / O-REC | R_power | Why |
|---|---|---|---|
| Q-STABLE, Q-NOSIGN, Q-NOWRITE (ADVANCE), SEQ, TX, Q0 | no | no | in-process, from L1–L3 |
| Q-RESTART | no | for a fsynced marker to survive a power loss | 457–471 |
| RA | **yes** | for the marker | §4.4 |
| L-H, R-abs | through `start`'s `D := X`: after an observed fault, O-REC (under DG-Q) or sticky; after S6f, neither | **yes**: `D` is "established" | §4.6–§4.7 |
| RQ.9a, R1.6a-Q, R1.5 | no | no | `X` and per-step answers; S-SQL |
| RQ.9b | through `start`'s `D := X` | for the honest power-loss equation | §4.8 |
| I2″, runs with crashes only | no | no (R_crash) | §4.8 |
| I2″, runs with power losses | the restart premise | **yes** | §4.8, `ploss⁻` |

**Within a process the sticky assumption is no longer used** at `0e7d408`: quarantine never
clears. It is used only across a restart that follows an observed fault, as one of the two
justifications of `start`'s `D := X`. So spec §5's R_power list keeps it, scoped to start.

---

## 8. The executable `S_Q` and its tests

**What was built.** `verification/refinement/s_q.py`, with these functions on a `World`:
- `request`, `emit`, `crash`, `power_loss` (honest or not), `recover` and `start`.

Its properties:
- It imports only `s_a`, and it decides with `s_a.T_A`.
- Each transition returns a record of the step's abstract events, with `X`, `D`, `H`, `T`, `M`
  and `F` before and after.
- A receipt's bytes are `S_A`'s `L(k, u)`.
- The controls replace these module functions: `_store_gate`, `_authorize`, `_quarantine`,
  `_sign_under_permit`, `_emit_line`, `_autocommit_check` and `_marker_refuses`.
- `QUERY_HEALTH_FIRST` models the F1 fix.

**The checker.** `q_violations` reads the records and checks:
- Q1–Q4 and RA;
- SEQ, R, LH, TX and Q0;
- I2″ and R1.6a's bytes;
- REFINE (RQ.9a) and RUN_REFINE (RQ.9b). RUN_REFINE builds `α` exactly as in §4.8.

**Its independence is narrow (m7).**
- It shares no transition code with `S_Q`, but it calls the same `s_a.T_A`.
- Q2, Q3, Q0 and SEQ read the events that `S_Q` reports. An `S_Q` that acted without recording
  the event would not be seen.
- So this is a consistency check between the model and its invariants. It is not independent
  evidence about the code.

**The generator.**
- Requests on two keys, and 25% of them carry a fault set. Of those:
  - 30% fail the marker, as `true` or `partial`;
  - a `COMMIT` that fails before its commit point fails its `ROLLBACK` half the time (H14).
- Emits, and crashes (4%).
- **Honest** power losses (2%; m2). The dishonest configuration is a separate test.
- Operator recoveries, and starts with startup faults (10%).
- Each power loss makes one `keep` choice for all keys.

**RED.**
- *Revision 1.* The new tests were written first. `python3 -I test_s_a.py`, from a temp dir, gave
  "Ran 38 tests, FAILED (errors=22)". Every R1c test that drives `S_Q` errored:
  - `KeyError: 'T_after'` 7 times;
  - unknown fault `ploss_after_commit` 12 times, `crash_after_commit` once, marker `partial` once;
  - no attribute `_autocommit_check` once.

  The 14 R1b tests passed. Control 7 itself had been run against `e9bd5be` by the reviewer, with no
  violation.
- *The first version.* "Ran 30 tests, FAILED (errors=16)" (no `s_q` module).

**GREEN.** CPython 3.13.18 gave "Ran 38 tests, OK", in 145 s, with R1b unchanged: 32,354 steps
and 0 disagreements. The 24 R1c tests also pass under CPython 3.12.3 (60,000 events, 0
violations).

**Generated configurations.**

| Configuration | Traces × events | Result |
|---|---|---|
| DG-Q, honest power loss (seeds 20261129 + 0…399) | 400 × 150 = 60,000 | **0 violations** of every invariant, RUN_REFINE included |
| no DG-Q | 400 × 150 | only `RA_restart_after_fault`, 199 times, each after a marker reported not persisted; 1,394 restarts refused by a marker |
| every power loss dishonest (m2) | 400 × 150 | only `RUN_REFINE` (987) and `I2pp` (1,531), never before the first `ploss⁻` |
| `QUERY_HEALTH_FIRST` (the F1 fix) | 100 × 150 | quarantined QUERY reads 519 → 0; 0 violations |

**Coverage of the first configuration.**

| What | Count |
|---|---|
| Reasons | barrier 192, commit 182, rollback 663, readback 202, `startup_barrier` 232, poisoned 458; `query_in_transaction` 0, as TX requires |
| Every fault event | each fires at least once |
| Every store guard, healthy and quarantined | for example P1: 5,171 and 4,078 |
| Signatures | 12,008 |
| Signed before a quarantine, emitted after (Q6) | 1,426 |
| ADVANCEs stopped before `BEGIN` | 14,374 |
| Starts blocked by DG-Q | 1,732 |
| Markers not persisted | 671, of which partial 245 |
| `crash_after_commit` | 80 |
| `ploss_after_commit` | 185 |
| Power losses with an unestablished key | 82 |
| Steps leaving `T` open | 4,322 empty, 566 holding a write |
| QUERY meeting an open transaction | 719 |
| Quarantined QUERY reads (F1) | 2,314 |

**Negative controls.** Each is a wrong `S_Q`, over 150 traces, and each must violate the named
invariant (counts from the green run).

| # | Control | Caught as |
|---|---|---|
| 1 | **retry clears H** (required; §12.7 `quarantine_bypass`) | **Q1 799**, Q2 1,672, Q3 909, TX 2,494, RUN_REFINE 1,482, LH 332, Q0 220, R 35 |
| 2 | no check before `BEGIN` | **Q3 5,492**, RUN_REFINE 491 |
| 3 | `Auth` ignores health, and no check before `BEGIN` | **Q2 1,765**, Q3 5,092, RUN_REFINE 474, R 46 |
| 4 | signed after quarantine (§12.7 `signed_after_quarantine`) | **Q2 489**, SEQ 4,486, R 457 |
| 5 | restart ignores the marker (no DG-Q) | **Q4 326**, RA 395 |
| 6 | a `COMMIT` error does not quarantine | **LH 149**, R 16, RUN_REFINE 518, Q0 68, TX 53, I2″ 4 |
| 7 | **a failed `ROLLBACK` does not quarantine** (the reviewer's mutant; I1) | **TX 752**, Q0 303 |
| 8 | **a quarantined QUERY signs**: `Auth` ignores health, `_store_gate` intact (m6) | **Q2 759**, R 83, RUN_REFINE 83 |
| 9 | **a read inside an open transaction**: no rollback or commit quarantine, and no autocommit test (the D3/m1 hazard; I1) | **R 36**, TX 2,009, Q0 388, LH 200, RUN_REFINE 724, I2″ 4 |

Controls 1–3 also show a few `REFINE` and `Q1` entries. In those wrong models a process dies inside
a quarantined request, through S6f or S6g, which the correct model never reaches.

**What this measures, and what it does not.**
- It measures that the model and the invariants agree on 60,000 events, and that the checker
  catches nine wrong models.
- It does not exercise the implementation, and it is not exhaustive.

---

## 9. Notes

1. **Finding F1: QUERY's database read while quarantined (I4).**
   - **What happens.** At `0e7d408`, `query_permit` takes the lock, tests autocommit (712), then runs
     `read_row` (716) with no health test, and only then refuses at `authorize` (717, 599).
   - **Why it matters.** If a `COMMIT` or `ROLLBACK` I/O error left a hot rollback journal while the
     connection reports autocommit, SQLite's next read rolls that journal back. It writes database
     pages, syncs them and deletes the journal. That is documented SQLite behaviour, "hot
     journals"; R1c has not reproduced it.
   - **Consequence.** That is storage access, and writing, on the faulted storage while
     quarantined. `0e7d408`'s "so the database is not touched" meant to rule it out, and §12.3 does
     not record it. No signature results, so Q-NOSIGN and `S_Q`'s Q-NOWRITE are intact, and `α_Q`'s
     `X` is defined after recovery. But "read-only" is wrong at the code.
   - **Fix.** M2.1 Task 3 is making QUERY test health before any read. `S_Q` models the fix with
     `QUERY_HEALTH_FIRST`, and with it, quarantined QUERY reads drop from 519 to 0 with no
     invariant broken.
2. **Stale text in spec §5, for the controller (Task 5; I5).** Three passages describe the T9
   store:
   - (a) "A failed `COMMIT`, a failed barrier and every process start leave the store
     durability-uncertain" (spec lines 368–369). At `0e7d408` a start runs the startup barrier and
     is `Healthy` on success (store.rs 561–566). A failed `COMMIT` or barrier quarantines;
   - (b) the S7 "retry" expectations (lines 399–404): "the replay and QUERY after the retry" get a
     receipt. At `0e7d408` they are silence;
   - (c) the "OWNER DECISION (not implemented): latch" paragraph (lines 401–405). §12.3's
     quarantine, marker and DG-Q now realize it.

   The "Barrier failure" bullets (lines 370–379: re-running the barrier on every receipt path while
   uncertain, and the flag's clearing) and maths §5.13's state `u` and its replay rows are stale in
   the same way. The sticky-failure item stays in R_power's list, scoped to a start after an
   observed fault (§7).
3. **R1's citations** stay those of `2f4f9db`; R1c's are those of `0e7d408`.
4. **The marker under DG-Q.** With `F` exact, the marker never decides a start. It defends the
   witness when DG-Q is imperfect. Control 5 is caught only without DG-Q.
5. **Scope of `ploss`.** The equation encodes R_power. A torn reconciliation by an operator (O-REC)
   is outside the model.
6. **Bookkeeping (m8).** `.claude/contract.json` now lists `verification/refinement/**`, so the
   earlier scope note is withdrawn. `.claude/state.json` records none of R1c's risks, and the
   controller should add two:
   - F1;
   - RA resting on DG-Q, together with the restart premise of L-H, R-abs and I2″.

---

## 10. What remains Open, by importance for the compositional argument

1. **R1.12, fence composition with forgetful and quarantined witnesses.** RQ.9b gives a
   per-witness premise: every signed receipt is one that an `S_A` run over the established image
   emits. That holds only under R_power and the restart premise. The fence needs `|B_eff| ≤ 1`,
   with `B_eff` including the witnesses for which these fail (O13's DG-Q leak `Q → B`). The missing
   link is a refinement mapping from `S_Q` to `WitnessFence.tla`'s witness action, in which
   quarantined counts as down and a gate failure counts as `B_eff` (O1).
2. **R_power.** Physical qualification; the errseq residual. A deployment gate.
3. **DG-Q and O-REC.** The supervisor policy, the alert, the independent authorization, and a
   written recovery contract that makes `start`'s `D := X` sound. RA stays Open until then.
4. **Mechanizing code → `S_Q`.** Every code claim is Argued. Two models would close the most:
   - a TLA+ or Apalache model with concurrent connections, the mutex and `T`;
   - Kani or loom against `S_Q`'s rows.
5. **R1.11 / R3.** Real-time linearizability (spec §12.6).
6. **R1.9 and R1.10 / R2.** R_crash, through the SIGKILL matrix, now including S6f in the crash
   suite (another task), and cross-language restart. Not re-run by R1c.
7. **Lower order.** `Tx::drop`'s quarantine (unwind only), and `poisoned` (test builds only).

---

## 11. Proposed text for the shared documents (for the controller)

**A maths row** (status table of `woven-maths-current.md`):

> **R1c, refinement over the quarantined store (2026-11-29; `0e7d408`; revision 1).** A layer `S_Q`
> over `S_A` adds health `H`, the connection's open transaction `T`, the marker `M`, the
> established image `D` and process events. The process events include a crash or power loss
> between `COMMIT` and the barrier.
>
> **Proved at `S_Q`:**
> - Q-STABLE, Q-NOSIGN, the §12.5 order, Q-RESTART;
> - Q-NOWRITE (a quarantined ADVANCE runs no statement, and QUERY signs nothing);
> - TX (a healthy store has no open transaction) and Q0 (every §12.3 trigger quarantines);
> - the one-step fail-closed inclusion of `S_Q` in `S_A`, and R1.6a-Q: a replay never changes
>   state and emits exactly `receipt(k, v)` or no signed evidence.
>
> **Proved at `S_Q` with the restart premise:**
> - L-H (`Healthy ⟹ X = D`) and R-abs (every signed state is committed and established);
> - a run-level simulation of `S_A` with `X_A = D`;
> - I2″ over runs with crashes and honest power losses.
>
> The restart premise is `start`'s `D := X`. At the code it needs R_power and, after an observed
> fault, operator recovery under DG-Q, or the sticky-failure assumption.
>
> **Argued at the code:** `store.rs` and `server.rs` implement `S_Q`. The linearization points
> are the store's critical sections. The 25 store lib tests are scenario evidence.
>
> **Measured on the model:** 60,000 generated events with 0 violations, and nine wrong models
> caught, among them "retry clears H" and "a failed ROLLBACK does not quarantine".
>
> **Finding F1 (`0e7d408`; M2.1 is fixing it):** a quarantined QUERY reads the database before it
> is refused. With a hot journal that read can write to the faulted storage.
>
> **Open:**
> - RA, restart authorization after an observed fault, which is DG-Q;
> - R_power, a deployment gate (dishonest power losses break I2″);
> - the fence composition R1.12.

**The §5.13 / spec §5 correction**, for the controller to word:

> "At `0e7d408` the durability-uncertain flag `u` is replaced by `Health` (spec §12.3). A replay or
> QUERY runs no barrier, and it is signed only while `Healthy`. In `S_Q` that implies every
> committed row is established (R1c L-H). At the code, that holds under R_power, and after an
> observed fault only with operator recovery (DG-Q) or the sticky-failure assumption. Within a
> process the sticky assumption is no longer used, because quarantine never clears. It remains in
> R_power's list for a start after an observed fault."

Together with that sentence, the three spec §5 passages of §9 note 2 need replacing.

---

## 12. Reproduce

```
cd kernel && cargo build --locked --release && cd ..        # R1b's woven-diff, for the S_A measurement
cd "$(mktemp -d)" && python3 -I <repo>/verification/refinement/test_s_a.py    # about 2.5 minutes
cd "$(mktemp -d)" && python3 -I <repo>/verification/refinement/test_s_a.py \
    QuarantineScenarioTest QuarantineGeneratedTest QuarantineIndependenceTest # R1c only, about 55 s
cd <repo>/kernel && cargo test --locked --offline -p woven-witness --lib store::   # at 0e7d408
```
