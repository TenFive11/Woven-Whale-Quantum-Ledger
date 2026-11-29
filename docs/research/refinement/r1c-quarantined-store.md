# R1c: refinement over the quarantined store

Research work package R1, continued (owner rating: Critical). Written 2026-11-29. R1c adds a layer
`S_Q` above `S_A` (R1, `r1-pure-witness.md`) that covers the merged store, gives its executable
form and tests, and states what the code discharges and what is left to deployment. It changes no
implementation file, no shared document and no recorded evidence.

**Pins.**
- Rust: `kernel/woven-witness/src/store.rs` and `server.rs` at **`0e7d408`** (M2.1-02/03 fix).
  Line numbers below are for that tree. R1 itself is pinned at `2f4f9db`, and its line numbers
  stay those of that tree.
- Spec: `docs/superpowers/specs/2026-11-29-rust-witness-m2-design.md` §5 (durability), §12.3
  (health, quarantine, the marker, DG-Q), §12.4 (rows Q1–Q9) and §12.5 (the normative sequence).
- Oracle: `verification/refinement/s_q.py` (this work), over `verification/refinement/s_a.py`
  (R1b, unchanged). Tests: `verification/refinement/test_s_a.py`, the classes `Quarantine*`.

**Status labels** are R1's: **Proved** means a complete written argument, given here, under the
stated assumptions. **Measured** means run and counted. **Argued** means a written argument,
tested, but not proved in full. **Open** means not yet established. Two levels are kept apart:
- *at `S_Q`*: a statement about the abstract machine of §2–§3, proved from its equations;
- *at the code*: the claim that `store.rs` and `server.rs` at `0e7d408` implement those equations.
  Every such claim is **Argued** by reading, with unit tests as evidence for particular scenarios.
  No claim at the code is Proved.

The random simulation of `S_Q` (§8) is a measurement **of the model**, not of the implementation,
and it is not exhaustive, so it is not model checking. It checks that the equations and the
invariants written here agree on 60,000 generated events, and that six wrong models are caught.

---

## 0. Status: before and after

**R1's obligations on the merged store.**

| # | Before R1c (R1 at `2f4f9db`) | After R1c (merged store, `0e7d408`) |
|---|---|---|
| R1.1 | Initial state. **Proved** for an empty database; **Argued** for an existing one (D3) | Unchanged for `X`. A start now also needs the marker to be absent, the synchronous readback to read `3` and the startup barrier to succeed (§3.4). **Proved** at `S_Q`; **Argued** at the code (store.rs 537–567); **Measured** by `open_with_marker_refuses`, `empty_marker_refuses_start`, `startup_barrier_failure_refuses` and `readback_failure_quarantines` |
| R1.2–R1.4, R1.7, R1.8 | as R1 §0 | **Unchanged.** `S_Q` calls `T_A` without change, so the decoder, authorisation, decision, encoder and integer obligations are untouched |
| R1.5 | A rejection preserves state. **Proved**, under E1 and S-SQL | E1 is dropped. A rejection preserves `X` on every fault branch, but `H` may degrade (a failed `ROLLBACK` quarantines). **Proved** at `S_Q` (§4.9); **Argued** at the code |
| R1.6a | **Proved** for the pure transition; on the merged store (T9) the bytes half held only when the store was certain or the barrier succeeded (final review m6) | Pure transition: **Proved**, unchanged. Merged store: restated as **R1.6a-Q** (§4.9). A replay never changes `X` or `D`, and it emits either exactly `receipt(k, v)` or no signed evidence. It emits the receipt iff the store is healthy and its `ROLLBACK` succeeds; at `0e7d408` no barrier runs on a replay, and L-H (§4.6) is why that is sound. **Proved** at `S_Q`; **Argued** at the code |
| R1.6b | **Argued** (rests on R1.7) | Unchanged |
| R1.9 | Durable transaction. **Open** (R2) | **Open.** R1c specifies the store step and its fail-closed branches (§3.2) and proves the §12.5 order at `S_Q` (§4.5). Durability itself is R_crash (measured in M2, not by R1c) and R_power (a deployment gate) |
| R1.10 | Crash and restart. **Open** (R2) | **Open.** `S_Q` adds crash, power loss, operator recovery and start (§3.4), and proves Q-RESTART at `S_Q`. The SIGKILL matrix and cross-language restart remain R2 |
| R1.11 | Concurrency. **Open** (R3) | **Open.** §5.2 argues that the store's critical sections linearize the store steps (**Argued**). Real-time order (spec §12.6) is not addressed |
| R1.12 | Fence composition. **Open** (R3) | **Open**, and first in §10 |
| I2″ | **Proved** at `S_A` | Also **Proved** over `S_Q` runs with crashes (needs R_crash) and with honest power losses (the equation that encodes R_power). With a dishonest power loss, a counterexample (§4.8) |
| I5 | Durable receipt correspondence. Order **Argued**; durability **Open** | Restated as R-abs (§4.7). **Proved** at `S_Q`. Its `X` half rests on R_crash; its `D` half *is* R_power |

**New obligations of the merged store.**

| # | Obligation | Status | Where |
|---|---|---|---|
| RQ.1 | The abstraction `α_Q` (implementation → `S_Q`) is well defined at quiescent points, and the store's critical sections linearize the store steps | **Argued** | §5 |
| RQ.2 | **Q-STABLE.** `Quarantined(w, t) ⟹ ∀ t′ ≥ t: Quarantined(w, t′)` within a process, with the first reason kept | **Proved** at `S_Q`. **Argued** at the code. **Measured** by the lib tests | §4.1, §6 |
| RQ.3 | **Q-NOSIGN.** No signature is computed at or after the quarantine transition | **Proved** at `S_Q`. **Argued** at the code (the mutex argument) | §4.2, §6 |
| RQ.4 | **Q-NOWRITE.** While quarantined, ADVANCE writes nothing and runs no statement; QUERY runs one read-only `SELECT` and signs nothing | **Proved** at `S_Q`. **Argued** at the code. **Measured** by `quarantined_advance_writes_nothing` | §4.3 |
| RQ.5 | **Q-RESTART.** A start with the marker present does not run (exit 3) | **Proved** at `S_Q`. **Argued** at the code. **Measured** by the lib tests | §4.4 |
| RQ.6 | **RA.** No process runs healthy after an observed fault unless an operator has recovered it | **Open: deployment gate DG-Q.** Not discharged by code. `S_Q` gives a counterexample without DG-Q (a marker that was not persisted) | §4.4, §7 |
| RQ.7 | **SEQ.** CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit (§12.5), and the replay and QUERY forms | **Proved** at `S_Q`. **Argued** at the code (the `guard:` markers) | §4.5 |
| RQ.8 | **L-H** (`Healthy ⟹ X = D`) and **R-abs** (a signed `(k, u)` is committed and established) | **Proved** at `S_Q`, where `D` means R_power. R_power itself is **Open** (deployment gate) | §4.6, §4.7 |
| RQ.9 | **Theorem Q.** `S_Q` refines `S_A` up to fail-closed weakening | **Proved** at `S_Q`. **Argued** at the code | §4.8 |
| RQ.10 | I2″ over `S_Q` runs | **Proved** at `S_Q`, under R_crash (crashes) and the honest power-loss equation (R_power). **Measured** (model): a dishonest power loss breaks it | §4.8 |
| RQ.11 | **R1.6a-Q** | **Proved** at `S_Q`. **Argued** at the code | §4.9 |

**Findings** (code that disagrees with the equations of §3): **none.** The notes in §9 record
spec and maths text that has not caught up with `0e7d408`, one place where "no storage access
while quarantined" is narrower than it sounds (QUERY reads), and one test-design result: under an
ideal DG-Q the marker is redundant.

---

## 1. Why a layer, and not a change to `S_A`

`S_A` is the pure witness of R1: one step, storage that never fails (E1), no crash (E4). Every
receipt it emits is the right one. The merged store adds three things that `S_A` does not have:
- failure, which turns a step that `S_A` would answer into silence or `storage_error`;
- health, which is state that `S_A` lacks and that outlives a step;
- process events (start, crash, power loss, operator recovery), between which `H` is lost and `M`
  is not.

`S_Q` keeps `T_A` as the decision and puts the store around it. Then R1's obligations R1.2–R1.4,
R1.7 and R1.8 carry over unchanged. The refinement question becomes one of inclusion, Theorem Q:
everything `S_Q` signs, `S_A` would sign at the same state, and every state `S_Q` reaches is a
state `S_A` reaches, or one that `S_A` reaches with a write still unconfirmed.

---

## 2. `S_Q`: state, inputs, observations

### 2.1 State

`Σ_Q = (X, D, H, M, F, ε, Π)`:
- `X : KeyId → V ∪ {⊥}`, the **committed** watermarks. This is `S_A`'s state, and `S_A`'s `T_A` reads it.
- `D : KeyId → V ∪ {⊥}`, the **durably established** image: what a power loss leaves when R_power
  holds (§7). `D` is a ghost, and no code computes it.
- `H ∈ {off, Healthy} ∪ {Quarantined(r) : r ∈ Reasons}`. `off` means no process runs.
  `Reasons = {startup_barrier, barrier, commit, rollback, query_in_transaction, readback,
  poisoned}`, store.rs 128–160.
- `M ∈ 𝔹`: the quarantine marker `<db_path>.quarantined` is present.
- `F ∈ 𝔹`, a ghost: a quarantine has been observed (the stderr line or exit 3) and no operator
  has recovered since. DG-Q acts on it.
- `ε ∈ ℕ`: the process instance, which counts starts.
- `Π`: the signed lines not yet handed to `send_all`, in order.

The oracle also keeps, per key, the history of established values. It is used only for the
dishonest power loss of §4.8.

The initial state is `(X₀, X₀, off, false, false, 0, ε)` with `X₀ = λk.⊥`, or an existing
database with `D = X`, under R1.1's assumption D3.

### 2.2 Inputs

- `req(k, f, φ)`: a request on a running process, `H ≠ off`. `k` and `f` are as in `S_A`. `φ` is
  the set of storage faults the step meets, and a fault fires only if the step reaches the
  operation it names:
  - `poisoned`: the store mutex is found poisoned, which happens in unwind builds only;
  - `begin`: `BEGIN IMMEDIATE` fails;
  - `read`: the `SELECT` fails;
  - `insert`: the `INSERT` fails;
  - `commit = applied | not_applied`: `COMMIT` returns an error after or before its commit point;
  - `barrier`: the directory sync after `COMMIT` fails;
  - `rollback = 1 | always`: the first `ROLLBACK` fails and a retry succeeds, or every attempt fails;
  - `query_in_tx`: QUERY finds the connection inside a transaction;
  - `marker`: the marker cannot be persisted.
- `emit`: the oldest line of `Π` is handed to `send_all`.
- `crash`: the process dies (SIGKILL, or an abort on panic in release builds).
- `ploss(keep)`: a power loss under R_power, with `keep` choosing, for each key with
  `X(k) ≠ D(k)`, which of the two survives. `ploss⁻` is a power loss that violates R_power.
- `recover`: operator recovery, offline (spec §12.3): diagnosis, `PRAGMA integrity_check`,
  reconciling the rows against trusted evidence, then removing the marker.
- `start(ψ, dgq)`: a process start, with startup faults `ψ ⊆ {readback, startup_barrier,
  marker}`, and `dgq` saying whether the deployment gate is in place.

### 2.3 Observations

These are `S_A`'s observations with one more refusal code, `refusal(storage_error)`, which is
H14, plus the emission of a signed line as a separate event. The `O_semantic` of a request
(R1 §1.9) is its decision and its signed evidence. Emission is `O_transport`. Spec §12.3 permits
a receipt signed before the transition to be emitted after it.

---

## 3. `T_Q`: the guarded equations

### 3.1 Notation

- `(X₂, g, o) = T_A(X, k, f)`.
- `StoreGuards = {W1, W2, N1, N2, P1, G6}`, the guards at which `T_A` reads `X(k)`.
- `quarantine(r)`:
  - if `H = Healthy`, or `H = off` during a start, then set `H := Quarantined(r)`;
    `M := M ∨ ¬φ.marker` (a marker that is already present counts as persisted); and `F := true`;
  - otherwise nothing changes, so the first reason stays.
- `Auth` is granted iff `H = Healthy`.
- `Sign(k, u)` appends `L(k, u)` (R1 §1.5) to `Π`.
- `Fail_a`: `ROLLBACK` attempt `a`. If it fails, the result is `silence`; if it succeeds,
  `storage_error`. It does not quarantine by itself. `ROLLBACK` attempt `a` fails iff
  `φ.rollback = always`, or `φ.rollback = 1` and `a = 0`.
- `FC_a`: `Fail_a`, and if the result is `silence`, then `quarantine(rollback)`.

`X' = X`, `D' = D` and `H' = H` unless a row says otherwise.

### 3.2 A request, `H ≠ off`

| Row | Condition | Effect | Answer |
|---|---|---|---|
| S0 | `g ∉ StoreGuards` (G0–G5.2, G7) | none, in either health | `o` |
| S1 | `g ∈ StoreGuards`, `poisoned ∈ φ` | `quarantine(poisoned)`, then continue | |
| S2 | `g ∈ {W1, W2, N1, N2, P1}`, `H ≠ Healthy` | no statement at all | silence |
| S3 | ADVANCE, `begin` | none (H10) | silence |
| S4 | ADVANCE, `read` | `FC₀` | `FC₀` |
| S5 | `g ∈ {N1, N2, P1}`, attempt 0 of `ROLLBACK` fails | `quarantine(rollback)`, then `FC₁` | `FC₁` |
| S5′ | `g ∈ {N1, N2}`, `ROLLBACK` ok | none | `o` (the refusal) |
| S5″ | `g = P1`, `ROLLBACK` ok | `Auth`, then `Sign(k, X(k))` | `o = receipt(k, X(k))` |
| S6a | `g ∈ {W1, W2}`, `insert` | `FC₀` | `FC₀` |
| S6b | `g ∈ {W1, W2}`, `commit = applied` | `X' = X₂`; `quarantine(commit)` | storage_error |
| S6c | `g ∈ {W1, W2}`, `commit = not_applied` | `Fail₀`; `quarantine(commit)` | `Fail₀` |
| S6d | `g ∈ {W1, W2}`, `COMMIT` ok, `barrier` | `X' = X₂`; `quarantine(barrier)` | storage_error |
| S6e | `g ∈ {W1, W2}`, `COMMIT` ok, barrier ok | `X' = X₂`, `D'(k) = X₂(k)`; `Auth`; `Sign(k, X₂(k))` | `o = receipt(k, X₂(k))` |
| S7a | `g = G6`, `query_in_tx` | `quarantine(query_in_transaction)` | silence |
| S7b | `g = G6`, `read` | none (H16) | silence |
| S7c | `g = G6`, otherwise | one read-only `SELECT`; `Auth`; if granted, `Sign(k, X(k) ?: N₀)` | `o` if granted, else silence |

In S5″, S6e and S7c the `Auth` is always granted when it is reached on a path from `H = Healthy`,
because no row between the health test and `Auth` changes `H`. The rows keep `Auth` because the
code keeps it (§6), and because the negative controls of §8 remove the earlier test.

### 3.3 Emission

`emit` takes `Π = l · Π′` and hands `l` to `send_all`, giving `Π := Π′`. It changes nothing else.

### 3.4 Process events

- `crash`: `H := off`, `Π := ε`. `X`, `D`, `M` and `F` are kept (R_crash: the committed state is
  what every later open sees).
- `ploss(keep)` (R_power): `H := off`, `Π := ε`. `X'(k) = X(k)` if `X(k) = D(k)` or `keep`, else
  `D(k)`. Then `D' := X'`, and `M` is kept: a persisted marker was fsynced, file and directory.
- `ploss⁻` (R_power violated): each key reverts to the established value before its newest one,
  so an acknowledged commit is lost. The marker may be lost too.
- `recover`, with `H = off`: `M := false`, `F := false`.
- `start(ψ, dgq)`, with `H = off`:
  1. if `dgq ∧ F`: nothing (the supervisor does not restart; DG-Q);
  2. otherwise `ε := ε + 1`, then:
     - if `M`: exit 3, `H = off` (store.rs 540–544, before the database is opened);
     - if `readback ∈ ψ`: `quarantine(readback)`, exit 3 (523–524, 545–550);
     - if `startup_barrier ∈ ψ`: `quarantine(startup_barrier)`, exit 3 (561–565);
     - otherwise `H := Healthy` and `D := X`. The startup barrier establishes what is committed.
       That is an R_power reading, and after an observed fault it is justified only by operator
       recovery (§7).

---

## 4. Invariants and proofs at `S_Q`

**Lemma 0 (the writes of `H`).**
- `H := Healthy` occurs only in `start`.
- `H := off` occurs only in `crash`, `ploss`, `ploss⁻` and an exit 3 within `start`.
- Every other write of `H` is `quarantine(r)`, which changes `H` only from `Healthy` (or from `off`
  inside a start).

*Proof.* By inspection of §3.2 to §3.4. ∎

A **process** is a maximal segment of a run between a `start` that sets `H := Healthy` or
quarantines, and the next `H := off`.

### 4.1 Q-STABLE (RQ.2). Proved at `S_Q`

Within a process, if `H = Quarantined(r)` at some point, then `H = Quarantined(r)` at every later
point of that process.

*Proof.* By Lemma 0, inside a process only `quarantine` writes `H`, and it is a no-op unless
`H = Healthy`. ∎

### 4.2 Q-NOSIGN (RQ.3). Proved at `S_Q`

Within a process, no `Sign` occurs at or after the first `quarantine` event.

*Proof.*
- `Sign` occurs only in S5″, S6e and S7c. Each time it directly follows a granted `Auth`, so
  `H = Healthy` at that `Auth`, and no row of §3.2 writes `H` between the `Auth` and the `Sign`.
- If a `quarantine` event came before that point in the same process, then `H ≠ Healthy` by
  Q-STABLE, which is a contradiction.
- Within one step, every row that quarantines (S1, S4, S5, S6a–d, S7a) has no `Auth` after its
  `quarantine`, except S1. After S1, `H ≠ Healthy`, so S2 or a denied `Auth` in S7c follows. ∎

Emission is not covered, and need not be: a line signed before the transition may be emitted
after it (spec §12.3; the oracle's "emitted_after_quarantine" count, §8).

### 4.3 Q-NOWRITE (RQ.4). Proved at `S_Q`

A request with `H = Quarantined(·)` leaves `X` and `D` unchanged.
- An ADVANCE (any key, fresh or replay, and including a storage-rule refusal) runs no statement
  (S2).
- A QUERY runs one read-only `SELECT` outside a transaction and signs nothing (S7c with a denied
  `Auth`), or runs nothing (S7a, S7b).
- A store-free guard (S0) does not touch the store.

*Proof.* These are the only rows reachable with `H ≠ Healthy`, apart from S1, which only
quarantines. None of them assigns `X` or `D`. ∎

### 4.4 Q-RESTART (RQ.5), Proved at `S_Q`; and RA (RQ.6), Open, DG-Q

**Q-RESTART.** A `start` with `M = true` does not set `H := Healthy` and runs no request.

*Proof.* Row 2 of `start` (§3.4) tests `M` first and exits. ∎

**RA (restart authorization).** A `start` that sets `H := Healthy` has `F = false`.
- *With `dgq`:* it holds by row 1 of `start`. That is only a restatement of DG-Q.
- *Without `dgq`:* it holds iff `M ⊇ F` at every start, that is, iff every marker attempt since the
  last recovery persisted.
- *Counterexample* (`test_marker_not_persisted_needs_dgq`):
  1. `req` with `φ = {barrier, marker}`;
  2. `crash`;
  3. `start(∅, dgq = false)` sets `H := Healthy` with `F = true`.
- The code cannot close this gap. After a storage fault, the same storage may be unable to persist
  the marker (spec §12.3, DG-Q), and `marker_write_failure_keeps_quarantine` exercises that case.
- So **RA is not a code property**. It is the deployment gate DG-Q (§7).

### 4.5 SEQ, the §12.5 order (RQ.7). Proved at `S_Q`

Each `Sign` in a step is preceded, in that step's event order, by:
- **a write (S6e):** `COMMIT` ok, then barrier ok, then a granted `Auth`. This is CommitSuccess →
  BarrierSuccess → AuthorizeReceipt → Sign;
- **a replay (S5″):** `ROLLBACK` ok, then a granted `Auth`;
- **a QUERY (S7c):** a granted `Auth`.

Every `emit` of a line comes after the `Sign` that produced it, in a later event. Emit is never
inside the step's critical section.

*Proof.* These are the event orders of the rows, and `emit` is a separate input (§3.3). ∎

### 4.6 L-H: a healthy store is established (RQ.8). Proved at `S_Q`

If `H = Healthy`, then `X = D`.

*Proof.* By induction over the run.
- `start` sets `H := Healthy` and `D := X` together.
- While `H = Healthy`, `X` changes only in S6b, S6d and S6e. S6e sets `D'(k) = X'(k)`, and the
  other keys are unchanged. S6b and S6d break `X = D` but quarantine in the same step.
- No other row changes `X` or `D` while healthy. Process events end the process. ∎

L-H is the reason a replay or a QUERY needs no barrier at `0e7d408`. The value they sign is in
`D`. The negative control `commit_error_not_quarantined` (§8) removes the quarantine of S6b and
breaks L-H and R-abs.

### 4.7 R-abs: abstract invariant R (RQ.8, restating I5). Proved at `S_Q`

If `Sign(k, u)` occurs, then:
- for `u ∈ V`: `X(k) = u` and `D(k) = u`, at that point;
- for `u = N₀`: `X(k) = ⊥ = D(k)`.

*Proof.*
- S6e: `X'(k) = D'(k) = X₂(k) = u`.
- S5″: `u = X(k)`, and `X = D` by L-H, since `Auth` was granted.
- S7c: `u = X(k)`, or `N₀` when `X(k) = ⊥`, with `X = D` by L-H. ∎

**What the two halves need.**
- `X(k) = u` is invariant R in the R_crash form: what `COMMIT` returned is what every later open
  sees, under S-SQL. The SIGKILL matrix of M2 §7 measures it, and R1c does not.
- `D(k) = u` is invariant R in the R_power form, where `D` means "on stable storage". It holds
  exactly under R_power's assumptions (§7). Nothing in code discharges them.

### 4.8 Theorem Q and I2″ over `S_Q` runs (RQ.9, RQ.10). Proved at `S_Q`

**Theorem Q (refinement up to fail-closed weakening).** Let `H ≠ off`, let `(X, k, f)` be in
`dom(T_A)`, let `(X₂, g, o) = T_A(X, k, f)`, and let `req(k, f, φ)` give `(X', o')`. Then:
- (a) `X' ∈ {X, X₂}`;
- (b) `o' = o`, or `o' ∈ {silence, refusal(storage_error)}`. In the second case the step signs
  nothing;
- (c) if `o'` is a receipt, then `o' = o` and `X' = X₂`;
- (d) if `H = Healthy` and no fault of `φ` fires, then `(X', o') = (X₂, o)`;
- (e) if `g ∉ StoreGuards`, then `(X', o', H') = (X, o, H)`, and `X₂ = X`.

*Proof.* By cases on the row of §3.2.
- **S0** gives (e), and `T_A` writes only on W1 and W2.
- **S2, S3, S4, S5, S6a, S6c, S7a and S7b** keep `X' = X` and answer silence or storage_error, with
  no `Sign`.
- **S6b and S6d** have `X' = X₂` and storage_error.
- **S5′, S5″, S6e and S7c** (granted) have `X' = X₂` (equal to `X` except on S6e) and `o' = o`.
  - S5″'s `receipt(k, X(k))` is `T_A`'s P1 answer.
  - S6e's `receipt(k, X₂(k))` is W1's or W2's.
  - S7c's is G6's.
- **S7c (denied)** gives silence.
- **(d):** with no fault, only S5′, S5″, S6e and S7c are reachable from `Healthy`. ∎

**I2″ over `S_Q` runs.** In any run of `S_Q` from an initial state that satisfies D3, using any
inputs except `ploss⁻`, two signed receipts `(k, u₁)` and `(k, u₂)` with `u₁, u₂ ∈ V` and equal
`(h, s)` have `u₁ = u₂`.

*Proof.* Two claims about each key `k` hold throughout the run:
- **(P1)** `X(k) = D(k)`, or `X(k)` is a W1/W2 successor of `D(k)`. A successor is `⊥ → r`, or a
  pair that is componentwise at least that of `D(k)` and strictly greater in at least one
  component.
- **(P2)** Every change of `D(k)` is to a W1/W2 successor of its previous value.

They hold by induction over the inputs:
- **S6e (D changes).** The step runs from `H = Healthy`, so `X = D` (L-H), and `T_A`'s W1 or W2 gives
  a successor of `X(k) = D(k)`. P1 holds again with `X = D`.
- **S6b and S6d (X changes, D does not).** These steps also run from `Healthy`, so `X₂(k)` is a
  successor of `D(k)`. After them the process is quarantined, and by Q-NOWRITE `X` does not change
  again in this process.
- **`start` (`D := X`).** By P1, the new `D(k)` is either the old one or a successor of it.
- **`ploss(keep)` (`D := X'`, with `X'(k) ∈ {X(k), D(k)}`).** The same argument applies.
- **Nothing else** changes `X` or `D`.

Now fix the two signed receipts, at times `t₁ ≤ t₂`.
- By R-abs, `D_{t₁}(k) = u₁` and `D_{t₂}(k) = u₂`.
- By P2, the pair of `D(k)` is componentwise non-decreasing. Every change strictly increases one
  component, and no change decreases one.
- The pair is the same at `t₁` and `t₂`, so `D(k)` did not change in `(t₁, t₂]`, and `u₁ = u₂`. ∎

**Without power loss** the same proof works with `X` in place of `D`, because `X` is never reverted.
So I2″ under crashes alone needs R_crash and not R_power.

**Under `ploss⁻`** P2 fails. A counterexample (`test_dishonest_power_loss_breaks_receipt_uniqueness`):
1. `start`;
2. ADVANCE `(1, 1, d = aa…)` signed;
3. `ploss⁻`;
4. `start`;
5. ADVANCE `(1, 1, d = bb…)` is accepted by W1 and signed.

That gives two signed tuples at `(w1, 1, 1)`. The same sequence with an honest `ploss` refuses
step 5 (N2).

**What DG-Q has to do with I2″.** The proof needs no DG-Q, because `start`'s `D := X` is taken as
an equation. That equation is where DG-Q enters at the code level (§7). After an observed
directory-sync fault, a startup barrier that succeeds on a fresh descriptor establishes what is
committed only if the filesystem kept failing until it was repaired (the sticky assumption of spec
§5), or if an operator validated the storage. DG-Q is what prevents a start that skips that
validation.

### 4.9 R1.6a-Q, the exact replay on the merged store (RQ.11), and R1.5. Proved at `S_Q`

Let `H ≠ off` and `X(k) = v ≠ ⊥`, and let the request be an in-domain ADVANCE whose storable `r`
equals `v`, so `T_A` takes P1.
- **(i)** `X' = X` and `D' = D` on every branch.
- **(ii)** `o' ∈ {receipt(k, v), refusal(storage_error), silence}`. When `o'` is the receipt, the
  signed evidence is exactly `(B(k, v), σ(k, v))` and the line is `L(k, v)`: the same bytes as
  every other receipt for `(k, v)` from that implementation. Otherwise the step signs nothing.
- **(iii)** `o' = receipt(k, v)` iff `H = Healthy`, `poisoned ∉ φ`, `BEGIN`, the `SELECT` and
  `ROLLBACK` attempt 0 succeed. No barrier runs. L-H gives `D(k) = v`, so R-abs holds without one.
- **(iv)** `H' = H`, except that a failed `ROLLBACK` gives `Quarantined(rollback)` and `poisoned`
  gives `Quarantined(poisoned)`.

*Proof.* The P1 path is S1, then S2, S3, S4, S5 or S5″. None assigns `X` or `D`. Only S5″ signs,
and it signs `X(k) = v`. `L(k, v)` is a function of `(κ, k, v)` (R1 §3.6). ∎

**R1.5 restated.** A rejection (N1, N2, or any of G0–G5.2 and G7) leaves `X` and `D` unchanged on
every branch. `H` may become `Quarantined(rollback)` (S5) or `Quarantined(poisoned)` (S1). The
proof is the same case analysis.

**How this changes R1 §3.6 (final review m6).** At T9, a replay while `u = uncertain` re-ran the
barrier and could answer `storage_error` (maths §5.13, the replay rows). At `0e7d408` there is no
`u`. A replay runs no barrier, and the store's health decides whether it is signed. So the bytes
half of R1.6a holds whenever a receipt is emitted, and whether one is emitted is (iii). The pure
R1.6a stays **Proved** as stated in R1.

---

## 5. The abstraction function `α_Q`, from the implementation to `S_Q` (RQ.1). Argued

### 5.1 The components

The state is read at a **quiescent point**: the store mutex is free, and no connection thread is
inside a critical section. A connection thread may hold a signed line that it has not yet sent.

| `S_Q` | Implementation (at `0e7d408`) |
|---|---|
| `X` | `α_R` of R1 §2.1, applied to the **committed** database: what a fresh connection reads, or what the next open sees after hot-journal recovery. This differs from what the shared connection sees only while a transaction is open. Between critical sections that happens only after a failed `ROLLBACK`, which has already quarantined (§5.3) |
| `H` | `off` if no process runs, or before `Store::open` returns, or after an exit 3. Otherwise `Guarded.health` (store.rs 334–338): `Healthy ↦ Healthy` and `Quarantined(r) ↦ Quarantined(r.as_str())` (147–160). The readback quarantine happens before a `Store` exists (545–550), and it maps to a transient `Quarantined(readback)` followed by `off` |
| `M` | `symlink_metadata(<db_path>.quarantined)` returns anything other than `NotFound`. That is exactly the start test (540–544): an empty file, a directory, a dangling symlink and a stat error all count as present |
| `Π` | The lines that `permit.sign` returned and that have not yet been passed to `send_all`: server.rs 168–169 up to 190, and 179 up to 182 |
| `ε` | The process instance |
| `D` | Ghost: the database state that survives a power loss when R_power holds. No code computes it |
| `F` | Ghost: the deployment knows of a quarantine, from the stderr line `woven-witness: quarantined: <reason>` (477) or an exit 3 (main.rs 79–80), and has not recorded an operator recovery since. This is the deployment's knowledge, and the witness does not hold it |

Faults map to `φ` and `ψ` as follows:

| Fault | Implementation |
|---|---|
| `poisoned` | `PoisonError` at `lock` (575–581). Possible only in unwind builds; the release profile aborts, which is `crash` |
| `begin` | `BEGIN IMMEDIATE` errs (644) |
| `read` | `read_row` errs (648 for ADVANCE, 716 for QUERY). This includes a foreign row, which is outside the domain (D3) |
| `insert` | The `INSERT` errs (665–672). `lock_val_text` returning `None` (661–664) is unreachable in the domain |
| `commit` | `COMMIT` errs (299–307). Whether SQLite had passed its commit point is not visible to the code, which is why it quarantines |
| `barrier` | `sync_dir` errs (309–312) |
| `rollback` | A `ROLLBACK` errs (606–612, 351–356). "1" also covers a failed `ROLLBACK` that leaves the connection in autocommit, where `fail` (352) answers `storage_error` without retrying |
| `query_in_tx` | `!is_autocommit()` at 712 |
| `marker` | `write_marker` errs (457–471) |
| `readback`, `startup_barrier` | 523–524 and 561–565 |
| (no separate fault) | `Tx::drop` while armed with a failing `ROLLBACK` quarantines (`rollback`, 241–242). It is reachable only on an unwind, or for a `PendingCommit` dropped without `commit`, which `server.rs` never does (174) |

### 5.2 Linearization

Each S_Q step is taken at one point of the implementation:
- a store step (S1–S7) is one store critical section, from `self.lock()` (641, 711) to the release
  of the guard: at the end of `begin_advance` or `query_permit`, or when the permit is dropped;
- a store-free step (S0) is taken at `classify` (server.rs 161);
- `emit` is taken at `send_all`.

The critical sections are totally ordered by the mutex, and that order is the `S_Q` sequence of
store steps. This needs three facts, each argued by reading:
- **L1.** The connection and `health` are fields of `Guarded`, inside `Mutex<Guarded>` (334–342).
  Rust ownership means neither is reached without the guard, and the crate forbids `unsafe`.
- **L2.** At a store guard, the branch is chosen inside the critical section, from the row read
  there (648–650, 716). That row is `X(k)` at the linearization point, because no other critical
  section runs in between. `classify` (outside the mutex) depends on `(k, f)` only.
- **L3.** `std::sync::Mutex` gives mutual exclusion and a happens-before order between successive
  holders.

This linearizes the store steps. It does not give R1.11: it says nothing about real-time order
between clients (spec §12.6) or about frames read concurrently, both of which are R3.

### 5.3 A lemma used by `α_Q`: no open transaction between critical sections while healthy

**Lemma (Argued).** At every quiescent point with `H = Healthy`, the connection is in autocommit.

*Argument.* Every path in `begin_advance` and `commit` that leaves a transaction open does so
after a failed `ROLLBACK`, and each such path quarantines:
- `fail_closed` (615–621);
- `rollback` (606–612);
- `Tx::drop` (241–242).

A failed `COMMIT` quarantines whatever `fail` returns (304). So S7a (`query_in_tx`) is unreachable
from `Healthy`. `S_Q` keeps it because the code keeps it (712).

Two consequences: `X` is what the shared connection reads whenever the store is healthy, and
while quarantined nothing reads inside the open transaction (642, 712).

---

## 6. Correspondence at the code, row by row. Argued

| `S_Q` row | `0e7d408` | Scenario evidence (unit tests; the 25 `store::` lib tests pass, `cargo test --locked --offline -p woven-witness --lib store::`, run 2026-11-29 for R1c on a clean `kernel/`) |
|---|---|---|
| S0 | server.rs 161–165: PING, refusals and `SeedOp` are answered before any store call | `tests/server.rs`, not run by R1c |
| S1 | store.rs 575–581 | `poisoned_lock_quarantines` |
| S2 | 642 (`guard:quarantine_before_begin`), before `BEGIN` at 644 | `quarantined_advance_writes_nothing`, `replay_after_fault_is_silent`, `other_key_after_fault_is_silent` |
| S3 | 644–646 | `tests/store.rs` `begin_busy_is_silence`, not run by R1c |
| S4, S6a | 648, 665–672, via `fail_closed` 615–621 | `tests/store.rs` `write_failure_is_storage_error`, not run by R1c |
| S5, S5′, S5″ | 677–689; `rollback` 606–612; the replay permit 684 | `failed_rollback_quarantines_advance_and_query` |
| S6b, S6c | 299–307 (`fail`, then `quarantine(Commit)`) | `commit_error_quarantines` |
| S6d | 309–312 | `barrier_failure_quarantines_for_life`, `marker_written_on_quarantine` |
| S6e | 299 (`guard:sqlite_commit`) → 309 (`guard:durability_barrier`) → 313 → 599 (`guard:authorize_receipt`) → server.rs 179 → 198 → store.rs 274 (`guard:sign_under_permit`) → server.rs 182 | `permit_holds_mutex_while_signing` |
| S7a–c | 710–718; 712; 716; 717 → server.rs 168–169 → 190 | `query_refuses_inside_an_open_transaction`, `query_after_concurrent_fault_is_silent` |
| `quarantine` | `quarantine_guarded` 486–492: first reason kept (487), state set first (490), then the marker and the stderr line (475–481) | `quarantine_lines_are_exact_and_printed_once`, `marker_write_failure_keeps_quarantine`, `failing_stderr_cannot_prevent_the_marker` |
| `start` | `open_with` 537–567; main.rs 79–80 (exit 3) | `open_with_marker_refuses`, `empty_marker_refuses_start`, `startup_barrier_failure_refuses`, `readback_failure_quarantines` |

**Q-STABLE at the code.** `health` is assigned in two places only: at construction, as `Healthy`
(555, once per process: server.rs 99), and in `quarantine_guarded`, as `Quarantined` and only from
`Healthy` (487–490). This was checked by search over `src/` at `0e7d408`.

**Q-NOSIGN at the code.** It rests on five facts, each read from `0e7d408`:
- (a) the witness computes signatures at exactly two sites, server.rs 168 and 198 (the kernel's
  `query_receipt` and `receipt`), and both are inside `SigningPermit::sign` (store.rs 271–275).
  This was checked by search;
- (b) a `SigningPermit` is built only in `authorize` (601), after the health test at 599, while the
  guard is held;
- (c) the permit owns the guard until it is dropped (257–261);
- (d) L1 and L3 of §5.2;
- (e) the closures passed to `sign` compute a receipt from a value and do not touch the store.

**The argument.** Let `C_q` be the critical section that sets `Quarantined`, and `C_s` the one that
holds a permit while a signature is computed.
- In `C_s`, `health = Healthy` at 599.
- Nothing in `C_s` writes `health` after 599, by (e) and because `quarantine` is not called on
  that path.
- So `C_q ≠ C_s`. By L3 one of them precedes the other, and if `C_q` came first, 599 would read
  `Quarantined`.
- Therefore every signature is computed before the transition. The planted fault
  `signed_after_quarantine` of spec §12.7 targets (c); its crash-suite run is not part of R1c.

---

## 7. What relies on DG-Q and R_power

**DG-Q** (spec §12.3) is not discharged by code. A witness that logged `quarantined:` or exited 3
must not be restarted automatically, for example through systemd `RestartPreventExitStatus=3`
plus an alert, and ideally it carries an authorization stored independently of the database.

**R_power** (spec §5; maths §5.13) is not discharged by code either. It assumes:
- an honest `fsync` on file and directory;
- a POSIX filesystem (ext4 or xfs, default journaling);
- SQLite's unix VFS;
- no ignored directory-sync error on SQLite's own descriptor (errseq; a residual hazard);
- physical power-loss qualification, which is a deployment gate.

**O-REC** is the operator recovery contract of §12.3: diagnosis, integrity check, and reconciling
the rows against trusted evidence. It is specified in prose only.

| Obligation | DG-Q | R_power | Why |
|---|---|---|---|
| Q-STABLE, Q-NOSIGN, Q-NOWRITE, SEQ | no | no | In-process properties. They need only §5.2's L1–L3 |
| Q-RESTART | no | for the marker to survive a power loss | The marker is created, written, then fsynced (file, then directory), 457–471 |
| RA | **yes** | yes (the marker's durability) | The marker may not persist (§4.4). Without DG-Q a crash and a restart lose the quarantine |
| L-H | after an observed fault, through `start`'s `D := X` | **yes**: `D` means "established" | A barrier that succeeds establishes only under R_power. After an observed fault, the startup barrier on a fresh descriptor establishes only under the sticky assumption or O-REC, and DG-Q makes O-REC happen |
| R-abs | as L-H | the `D` half **is** R_power | The `X` half is R_crash, measured by M2's SIGKILL matrix and not by R1c |
| Theorem Q, R1.6a-Q, R1.5 | no | no | State `X` and per-step answers only; S-SQL |
| I2″ over runs with crashes | no | no (R_crash) | §4.8, with `X` for `D` |
| I2″ over runs with power losses | through `start`'s equation | **yes** | §4.8. `ploss⁻` is a counterexample |

**At `0e7d408` the sticky-failure assumption is no longer used within a process.** Spec §5 and
maths §5.13 introduced it to justify clearing `u` on a later successful barrier. Quarantine never
clears, so an observed failure is absorbing for the process. It survives only across a restart,
where O-REC (with DG-Q) or the sticky assumption must justify `start`'s `D := X`.

---

## 8. The executable `S_Q` and its tests

**What was built.** `verification/refinement/s_q.py` implements §2–§3 as functions on a `World`:
`request`, `emit`, `crash`, `power_loss` (honest, or not), `recover` and `start`.
- It imports only `s_a`, and a test checks this.
- It decides each request with `s_a.T_A`, unchanged.
- Each transition returns a record of the step's abstract events, in order. A receipt's bytes are
  `S_A`'s `L(k, u)`, with `S_A`'s own RFC 8032 signer.
- The helpers that the negative controls replace (`_store_gate`, `_authorize`, `_quarantine`,
  `_sign_under_permit`, `_emit_line`, `_marker_refuses`) are module functions, so a control
  patches them for the length of a test, and the file is never edited.

**The checker.** `q_violations` in `test_s_a.py` reads only the records. It recomputes `T_A`
itself and shares no code with `S_Q`'s transitions. It checks every invariant of §4:
- Q1 (Q-STABLE), Q2 (Q-NOSIGN), Q3 (Q-NOWRITE) and Q4 (Q-RESTART);
- RA;
- SEQ (§12.5, with the replay and QUERY forms, a healthy granted `Auth`, emission outside the step);
- R (R-abs), LH (L-H), I2″ over the whole trace, and R1.6a's bytes (each signed line equals
  `S_A`'s `L(k, u)`);
- REFINE (Theorem Q (a)–(e)).

**The generator.** `gen_trace` produces requests on two keys: ADVANCE near the key's committed
watermark (replays, equal-sequence conflicts, regressions and writes), QUERY, PING, a spoofed key,
a bad request, an unknown op and an unknown pin. 25% of requests carry a random fault set, and
30% of those also fail the marker. The other inputs are emits, crashes (4%), honest or dishonest
power losses (2%), operator recoveries, and starts with startup faults (10%). Each power loss
makes one `keep` choice for all keys, a restriction of §3.4.

**RED** (the tests were written before `s_q.py` existed): `python3 -I test_s_a.py` from a temp
dir gave "Ran 30 tests, FAILED (errors=16)". All 16 new tests errored: 15 with
`ModuleNotFoundError: No module named 's_q'` and 1 with `FileNotFoundError` for `s_q.py`. The 14
existing tests passed.

**GREEN.** See §12 for the command. CPython 3.13.18: "Ran 30 tests, OK", in 130 s. The R1b
measurement is unchanged: 32,354 steps, 0 disagreements. The 16 R1c tests alone also pass under
CPython 3.12.3, with identical counts.

| Configuration | Traces × events | Result |
|---|---|---|
| DG-Q, honest power loss (seeds 20261129 + 0…399) | 400 × 150 = 60,000 | **0 violations** |
| no DG-Q | 400 × 150 | only `RA_restart_after_fault` (383), each after a marker that was not persisted since the last recovery; 1,139 restarts refused by a persisted marker |

Coverage of the first configuration:
- every reason: barrier 228, commit 215, rollback 606, `query_in_transaction` 86, readback 190,
  `startup_barrier` 200, poisoned 463;
- every fault event;
- every store guard, both healthy and quarantined, for example P1 5,094 and 4,244;
- 11,872 signatures;
- 1,579 lines signed before a quarantine and emitted after it (Q6);
- 14,839 ADVANCEs stopped before `BEGIN`;
- 1,782 starts blocked by DG-Q;
- 678 markers not persisted;
- 108 power losses with an unestablished key.

**Negative controls.** Each is a wrong `S_Q`, generated over 150 traces, and each must violate
the named invariant.

| Control | What it changes | Caught as (counts) |
|---|---|---|
| **retry clears H** (required; spec §12.7 `quarantine_bypass`) | while quarantined, an ADVANCE retries the barrier and a success sets `H := Healthy` | Q1_stable 652, Q2 2,907, Q3 796, LH 658, R 104, I2″ 4 |
| no check before `BEGIN` | `guard:quarantine_before_begin` removed | Q3 5,804 |
| `Auth` ignores health, with no check before `BEGIN` | both defences removed | Q2 3,140, Q3 5,430, R 126, I2″ 5 |
| signed after quarantine (§12.7 `signed_after_quarantine`) | the signature is computed at emission, after the permit | SEQ 4,459, Q2 570, R 497 |
| restart ignores the marker (no DG-Q) | `_marker_refuses` is false | Q4 300, RA 412 |
| commit error not quarantined | S6b and S6c stay healthy | LH 185, R 22 |

The counts are from the first green run. The restart control is run without DG-Q, because under
the modelled DG-Q the supervisor never starts a witness with a known fault, so the marker is never
consulted (§9, note 4).

**What this measures, and what it does not.**
- It measures that the model and the invariants written here agree on 60,000 generated events,
  and that the checker is not vacuous (six controls).
- It does not exercise the implementation. The correspondence of §5–§6 is argued, and the cited
  unit tests are its scenario evidence.
- It is not exhaustive. A TLC or Apalache model of `S_Q` would make Q-STABLE, Q-NOSIGN, L-H and
  R-abs **Model-checked** within bounds (§10, item 4).

---

## 9. Notes

1. **QUERY reads while quarantined.** The commit title of `0e7d408` says "no storage access while
   quarantined", but that holds for ADVANCE only (642). `query_permit` checks autocommit (712),
   runs `read_row` (716), and only then is refused at `authorize` (717, 599). This is a read-only
   `SELECT` outside a transaction, and it signs nothing. It violates no §12.3 invariant, and §12.3
   requires silence, not the absence of any read. `S_Q` models it (S7c). *Proposal, for the
   owner:* either state this in §12.3, or test health before `read_row` too. A failing read on a
   faulted disk would then not be attempted.
2. **Stale text.** Spec §5 ("Barrier failure": the durability-uncertain flag, re-running the
   barrier on every receipt path, and its clearing) and maths §5.13 (the state `u`, the rows
   "`u = uncertain`, `B` ok → receipt" and the sticky-failure paragraph) describe the T9 store.
   At `0e7d408` there is no `u`. §12.3 supersedes it with quarantine, a replay runs no barrier,
   and the sticky assumption is used only across restarts (§7). This is for the controller to
   refresh. R1c does not edit either document.
3. **R1's citations.** R1's store line numbers stay those of `2f4f9db`. R1c's are those of
   `0e7d408`.
4. **The marker under DG-Q.** When the supervisor knows of every quarantine (`F` exact), the
   marker never decides a start. Its value is as the code's own defence when DG-Q is imperfect: a
   supervisor that misses the stderr line, or an operator start without recovery. The control
   "restart ignores the marker" is caught only without DG-Q.
5. **Scope of `ploss`.** The equation encodes R_power, with the database atomic per transaction
   and established values surviving. A real power loss can also tear what the operator
   reconciles (O-REC), and that is outside the model.
6. **The contract.** `.claude/contract.json` lists `docs/research/**` but not
   `verification/refinement/**` in `files_to_change`. R1b's commit `5d8632d` predates the
   contract's base `f1a3329`, so it was never flagged. R1c's changes to `verification/refinement/`
   are outside the listed globs until the controller adds them.

---

## 10. What remains Open, by importance for the compositional argument

The goal is a compositional argument from the abstract protocol to the executable witness and
its deployment assumptions. In order:

1. **R1.12, fence composition with forgetful and quarantined witnesses.** `S_Q` gives the
   per-witness premise "every signed receipt is one `S_A` signs from an established state"
   (Theorem Q, R-abs, I2″), only under R_power and, at a restart, O-REC or DG-Q. The fence needs
   `|B_eff| ≤ 1`, with `B_eff` including the witnesses for which these fail: forgetful under power
   loss, or restarted without recovery (O13's DG-Q leak `Q → B`). A refinement mapping from `S_Q`
   to `WitnessFence.tla`'s witness action, in which a quarantined witness counts as down and a
   gate failure as `B_eff`, is the missing link (open item O1).
2. **R_power.** Physical power-loss qualification, and the residual errseq hazard (an ignored
   directory-sync error on SQLite's own descriptor). This is a deployment gate, and nothing in
   code discharges it.
3. **DG-Q and O-REC.** The supervisor policy, the alert, the independently stored authorization,
   and a written recovery contract (what "reconciling rows against trusted evidence" must
   establish so that `start`'s `D := X` is sound). RA (RQ.6) is Open until then.
4. **Mechanizing the code → `S_Q` correspondence.** Every code-level claim here is Argued. Two
   steps would close the most:
   - a TLA+ or Apalache model of `S_Q` with concurrent connections and the mutex, to model-check
     Q-NOSIGN under interleavings;
   - a bounded check of `store.rs` (Kani or loom) against `S_Q`'s rows.
5. **R1.11 / R3, concurrency.** Real-time linearizability (spec §12.6), beyond §5.2's per-step
   linearization.
6. **R1.9 and R1.10 / R2, durability and restart.** R_crash rests on the SIGKILL matrix (M2 §7),
   whose crash suite is being updated now for the Q rows, and on cross-language restart. Neither
   is re-run by R1c.
7. **Lower-order items.** Note 1 (QUERY's read while quarantined). `Tx::drop`'s quarantine, which
   is reachable only on an unwind. `poisoned`, which is a test-build fault only: release aborts,
   which is `crash`, and DG-Q.

---

## 11. Proposed text for the shared documents (for the controller)

**A maths row** (for the status table of `woven-maths-current.md`, next to the R1 rows):

> **R1c, refinement over the quarantined store (2026-11-29; `0e7d408`).** A layer `S_Q` over `S_A`
> adds health `H ∈ {off, Healthy, Quarantined(r)}`, the marker `M`, the established image `D`
> (R_power) and process events. **Proved at `S_Q`:**
> - quarantine is stable within a process (Q-STABLE);
> - no signature is computed at or after the transition (Q-NOSIGN);
> - a quarantined ADVANCE runs no statement and QUERY signs nothing (Q-NOWRITE);
> - a start with the marker present exits 3 (Q-RESTART);
> - the §12.5 order holds (SEQ);
> - `Healthy ⟹ X = D` (L-H), and every signed state is committed and established (R-abs);
> - `S_Q` refines `S_A` up to fail-closed weakening (Theorem Q);
> - I2″ holds over runs with crashes and honest power losses;
> - R1.6a-Q: a replay never changes state and emits exactly `receipt(k, v)` or nothing.
>
> **Argued at the code:** `store.rs` and `server.rs` at `0e7d408` implement `S_Q`, with the
> critical sections of the store mutex as linearization points. 25 store lib tests pass as
> scenario evidence. **Measured on the model:** 60,000 generated events with 0 violations, and six
> wrong models caught, including "retry clears H" (`verification/refinement/test_s_a.py`).
> **Open:**
> - restart authorization after an observed fault (RA) is DG-Q and is not discharged by code;
> - R_power is a deployment gate (`ploss⁻` breaks I2″);
> - the fence composition R1.12.

**A §5.13 correction** (maths and spec §5), for the controller to word: "At `0e7d408` the
durability-uncertain flag `u` is replaced by `Health` (spec §12.3). A replay or QUERY runs no
barrier and is signed only while `Healthy`, which implies that every committed row is established
(R1c L-H). The sticky-failure assumption is no longer used within a process."

---

## 12. Reproduce

```
cd kernel && cargo build --locked --release && cd ..          # R1b's woven-diff, for the S_A measurement
cd "$(mktemp -d)" && python3 -I <repo>/verification/refinement/test_s_a.py      # about 2 minutes
cd "$(mktemp -d)" && python3 -I <repo>/verification/refinement/test_s_a.py \
    QuarantineScenarioTest QuarantineGeneratedTest QuarantineIndependenceTest   # R1c only, about 35 s
cd <repo>/kernel && cargo test --locked --offline -p woven-witness --lib store::   # the scenario evidence
```
