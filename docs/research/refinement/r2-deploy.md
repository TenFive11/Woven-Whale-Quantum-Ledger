# R2-DEPLOY: deployment refinement obligations (interface)

Date: 2026-11-30. Track R-123 of the phase 3 contract. **An interface document only.** No
runtime code, no deployment, no hardware selected, nothing decided. Production is NO-GO.
Register: [`register.md`](register.md), rows R2.1 to R2.10.

Authority: the owner's ruling, item (7) of the decision "Phase 3 binding decisions" in
`.claude/state.json` (R2-DEPLOY: "interfaces now"); item (4) of the same decision (Assumption A:
the `AdvanceAnchor` contract; no hardware selected; OD-14 not closed); and the decision
"Post-merge reconciliation and owner rulings (2026-11-30)", items (2) quarantine trigger rule,
(3) DG-Q and (4) the shared failure-domain constraint.

**What R2 refines.** The models above it assume things about the physical system: that a
committed row survives (the restart premise `D := X` of `S_Q`), that a quarantined witness does
not come back healthy unaided (RA), that at most one witness of a key is Byzantine or forgetful
(`|B_eff| ≤ 1`), that a key is held only by its signer. R2 states each as an obligation on a
deployment. "Concrete ⊑ abstract" here reads: every behaviour of the deployed system is a
behaviour the model allows.

**Labels** (the repository's ladder): **Specified** means the requirement text exists in the
repository and is cited; it is not shown to hold for any deployment. **Open** means no artifact
establishes it. **Modeled** (O13-F) means computed from a model at illustrative rates, never
measured. Nothing here is proved or measured on a deployment, because no deployment exists.

---

## 1. Obligations

| # | Obligation | Abstract side (what the model assumes) | Concrete side | Status |
|---|---|---|---|---|
| R2.1 | **R1.9, durable transaction.** A witness step that writes is one SQLite transaction, and a receipt is signed only from a committed and established row | `S_Q` S3-S6e, SEQ (RQ.7), R-abs (RQ.8) | `store.rs`, `server.rs`; the Python witness | **Open** as a whole (`r1c-quarantined-store.md` §0). Parts: the step and its order at `S_Q` are **Argued** here (R1c's own label is "Proved at `S_Q`", a written argument approved by the R1c review; under the owner's 2026-11-30 classification a promotion is the owner's, so the register does not repeat it); R_crash **Measured** by the M2 crash suite (quoted from `docs/research/woven-maths-current.md` §5.13, not re-run here); R_power: R2.3 |
| R2.2 | **R1.10, crash and cross-language restart.** A SIGKILL at any statement or syscall boundary leaves `α` before or after the step; a restart in the other language preserves `α` and behaviour | `S_Q` process events `crash`, `start` | M2 crash and interop suites | **Open** as labelled (R1, R1c). R_crash and cross-language restart are **Measured** against expected states (quoted), **not** against `S_Q`: no trace-conformance checker exists (scout proposal R2-N1) |
| R2.3 | **R_power.** After a power loss, every row whose receipt was emitted is on stable storage (honest `fsync`, filesystem semantics, the errseq residual) | the restart premise `D := X`; ghost `D` of `S_Q` | the storage stack of each witness host | **Specified** (maths §5.13, invariant R; the Rust mitigation `synchronous=EXTRA` plus the directory-sync barrier). **Open**: "R_power is not measured at all" (`docs/research/woven-maths-current.md` line 1010); physical power-loss qualification not done (risk register, `.claude/state.json` `open_risks`). The reference is a known limitation (hot journal after unlink) |
| R2.4 | **RA and DG-Q.** No witness or signer process runs healthy after an observed storage fault unless an independent operator recovery authorized it; a marker on the faulted storage is not proof | `S_Q` `RA`; `start` refused with the marker (Q-RESTART) | supervisor policy, alerting, the authorization path | **Specified** (owner ruling, post-merge item 3: mandatory, non-waivable). **Open**: not deployment-verified; `S_Q` gives a counterexample without it (R1c §4.4, **Measured (model)**: 199 restarts after a fault) |
| R2.5 | **O-REC, the recovery contract.** Operator recovery restores a state that makes `start`'s `D := X` sound | the restart premise | a written procedure | **Open**: prose only (R1c §7) |
| R2.6 | **Failure domains, `|B_eff| ≤ 1`.** For each key, at most one of its four witnesses is Byzantine or forgetful at any time, counting correlated events (power, storage, virtualization, administration, custody, recovery authority) and counting a DG-Q leak or an R_power failure as forgetful; a signer database rollback is a stale copy | the fence's one-fault configs; R3-FENCE's constant lemma (`register.md` R3-F.1) | the placement of witnesses and signers | **Specified** (post-merge item 4; M4-A §8.1 and the domain table §8.2, whose requirements are **Open (proposed)**). The need is **Model-checked within bounds** in the negative direction with two restorers: a double signature at one sequence number in `formal/witness_fence/results/x_restore.out` (NoConflict violated), and two values certified at one slot with nothing signed in `r3/r3f_out_x_restore` (the certificate clause of `SignerIface` fails). Availability under correlation is **Modeled** only (`docs/research/availability/o13-full.md`); no rate is measured |
| R2.7 | **Anchor device (Assumption A).** For an anchored witness, a device that implements `AdvanceAnchor(A_expected, A_next)` over `A = (g, c, R)` with the outcomes Committed, Rejected, Uncertain (quarantine) and Unavailable, never rolled back | `docs/research/anchoring/advance-anchor-interface.md` §3, §4 and §7 (device requirements); `WitnessAnchor.tla` (`NeverForgets`) | a device: **none selected** | **Specified** (owner ruling item 4). The interface's properties are **Model-checked within bounds (simulator)** per that document §9 (its fix wave is in progress; cited by section only). **Open**: hardware adapter, non-rollback qualification, deployment evidence; OD-14 not closed (§11 there) |
| R2.8 | **Key custody.** The validator seed is readable only by its signer process; witness keys of one key's set are not held by one party | the core's `Byzantine` set is the only source of non-honest signatures (S1's M-NOCOMP); the fence's `Liars` | key files, processes, HSM/TPM | **Open.** M4-A decision 5 (process boundary) is undecided; CAP-1 is **Open (proposed)** (M4-A §5). A stolen validator key signs outside the fence (votes carry no receipt), which is a Byzantine validator, not a witness fault |
| R2.9 | **Roster and pins.** The pinned roster and TLS pins in the deployment are the ones the models assume (four witnesses per key, threshold 3; fixed roster per height) | `Witnesses`, `T = 3`; S1's M-ROSTER | configuration | **Specified** (maths §5.2; `WovenP2_Core.tla` constants). **Open** at any deployment |
| R2.10 | **Time.** Nothing in the safety argument reads a clock; the round deadline (change 37) and the re-enrolment quiet period of the anchored witness are timing assumptions for liveness and for the generation argument (`WitnessAnchor.tla` header) | none for fence safety under one generation; the quiet period for generation changes | host clocks | **Specified** for the quiet period (O5 design). **Open** at any deployment; L1-C1's timing assumptions are research only (runtime HOLD) |

## 2. What R2-DEPLOY does not cover

- The code-to-model refinement of one witness (R1, RQ at the code) and of the signer
  (`r1-signer.md`).
- The composition of four witnesses and the signer into the fence, and of the fence into the
  core: `register.md` §R3.

## 3. Next artifacts (smallest first)

1. Relabel R1.9 as a composition of its parts (the step and its order at `S_Q` with the restart
   premise, at the rung the owner assigns to R1c's reviewed argument under the post-merge ruling's
   item (5); R_crash Measured; R_power Open), if the owner accepts the wording (scout R2-N3; an
   owner labelling decision).
2. A trace-conformance checker from the M2 crash-cut records to `S_Q` (scout R2-N1): would give
   R2.2 a "Measured against `S_Q`" label for the recorded cuts. It reads existing records; it
   needs `s_q.QUERY_HEALTH_FIRST` set to the merged code's order first (R2-N2).
3. A written O-REC procedure (R2.5) and a DG-Q supervisor design (R2.4), each as owner text.
4. Physical power-loss qualification of one storage stack (R2.3): an external site or owner action;
   no repository artifact can close it.
