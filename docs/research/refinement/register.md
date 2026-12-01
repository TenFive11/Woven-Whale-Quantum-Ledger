# R1 to R3 refinement obligation register

Date: 2026-11-30; revised 2026-12-01 after the independent review (CHANGES REQUIRED, no STOP). Track R-123 of the phase 3 contract (`.claude/contract.json`, done_when "the
R1 to R3 obligation register is updated with one moved label or one new artifact per layer, or
the reason none moved"). This is the single register of every R1, R2 and R3 obligation. The
detailed statements stay where they are; each row cites them.

**Authority.** The owner's ruling, item (7) of the decision "Phase 3 binding decisions" in
`.claude/state.json`: four composition artifacts are authorized:
- **R3-FENCE**: the witness transition to the fence: `|Q1|, |Q2| ≥ 3` gives `|Q1 ∩ Q2| ≥ 2`;
  with `|B_eff| ≤ 1` an honest, non-forgetful witness is in the intersection; conflict defined
  by operation identity, generation, height, signing slot and permitted progression; delayed
  evidence, generation changes and exact-target authorization covered; O5.1 not assumed;
- **R3-CORE**: witness authorization safety and signer refinement imply an honest signing
  history, over every signing path;
- **R2-DEPLOY** and **R1-SIGNER**: interfaces now.

**Sources.** `r1-pure-witness.md` (R1), `r1c-quarantined-store.md` (R1c), the phase 3 scout
report on R1 to R3 and its independent critic (working files, not in the repository; where they
disagree the critic's corrections are applied and marked "(critic Cn)"), and the phase 3 artifacts cited per row.

**Layers.**
- **R1, witness and signer.** One witness process against `S_A` and `S_Q` (R1.1 to R1.8, the
  invariants, RQ.1 to RQ.12 at the code), and the validator signer against the core and the
  fence client (R1-SIGNER).
- **R2, deployment.** Durability, crash and restart, power loss, quarantine gates, failure
  domains, anchor device, custody (R1.9, R1.10, R2-DEPLOY).
- **R3, fence and core.** Concurrency at one witness (R1.11), the witness to fence mapping
  (R1.12), the fence to the core's signer interface (R3-FENCE), and the composition into an
  honest signing history (R3-CORE).

**Labels.** The repository's ladder, nothing else: **Open** (no artifact), **Argued** (a written
argument; cited), **Model-checked within bounds** (TLC or the simulator at the named constants;
the config and log are named), **Measured** (run and counted; the run is named). A source
document's own label is quoted where it differs, as "(source: …)". No row is proved: a written
proof in a source document is **Argued** here. The owner's classification (decision "Post-merge
reconciliation and owner rulings (2026-11-30)", item (5)) puts an independently reviewed
derivation on the rung "reviewed proof within stated assumptions"; R1c's reviewed arguments are
candidates for that rung, and promotion is the owner's call, so they stay Argued here (critic C5).
Interface rows also say **Specified** where the requirement text exists in the repository; that
is not a label of the obligation's truth. Three qualifiers sit on the ladder's rungs and are not
rungs of their own: "**Measured (model)**" is Measured on a random simulation of a model
(`S_Q`), not on an implementation; "**Model-checked within bounds (simulator)**" is the A-IF
simulator's exhaustive exploration at its stated schedules; "**modeled**" availability figures
(O13-F) are computed at illustrative rates and carry no label of truth.
"Quoted" means the figure is taken from the cited document and was not re-run for this register.

Direction: every row reads "concrete ⊑ abstract".

---

## 0. Summary: what moved in phase 3

| Layer | New artifact or moved label | Evidence |
|---|---|---|
| R1 | **New artifact:** the R1-SIGNER interface, obligations R1-S.0 to R1-S.8. Also new: a consistency check that the interface's slot clauses hold for the core's own honest validators (**Model-checked within bounds**, one validator per axis); it checks no signer against the core, so R1-S.1 to R1-S.3 stay Open | `r1-signer.md`; `r3/r3c_1x1_crash.log` (rows R1-S.2, R3-C.1) |
| R2 | **New artifact:** the R2-DEPLOY interface, obligations R2.1 to R2.10. **No label moved**, because no deployment exists to measure, and the phase 3 inputs that touch R2 (A-IF, O13-F, M4-A §8) are a specification, a simulator of an interface and a model at illustrative rates | `r2-deploy.md` |
| R3 | **New artifact and moved labels:** a TLC refinement check that the witness fence refines `SignerIface`, the one-key signer interface (R3-F.3), complete at one and at two operations per copy, with a ghost-history check that the signed history is one chain, broken mappings that fail, and one run outside `|B| ≤ 1` that fails; and a consistency check of the interface against the core's honest validators (R3-C.1). The quorum-intersection lemma (R3-F.1) moves from Argued to **Model-checked within bounds** (exhaustive over the subsets of four witnesses). The arrow "fence ⊑ the core's honest-signer assumption" moves from **Open, no artifact** (scout §6) to **Argued** (§4), on the Open premises A1 to A5 and on R3-F.3. It is not model-checked: R3-F.3 and R3-C.1 are two refinements into one interface and do not compose into fence ⊑ core | `formal/witness_fence/WitnessFenceR3.tla`, `formal/witness_fence/WitnessFenceR3Chain.tla`, `formal/formal_p2_corrected/WovenP2_R3Signer.tla`, `r3/` |

What did **not** move: R1.12 (a mapping from `S_A`/`S_Q` to the fence's witness action) stays
**Open**; the check here starts at the fence model, not at the witness. Generation changes
(anchored witnesses) are not under the new mapping (R3-F.4).

---

## 1. R1: witness and signer

### 1.1 One witness against `S_A` (`r1-pure-witness.md` §0, pins: runner sha256 `7fa457b6…eb9d`, Rust `2f4f9db`)

Abstract side throughout: `S_A = (X_A, I_A, T_A, O_A)` (r1 §1.2 to §1.5) and, for the merged
store, `S_Q` (r1c §2, §3). Concrete side: the pinned Python `Handler.handle` (`S_P`), Rust R-M1
`advance` and R-M2 `handle` (`S_R`), and `store.rs`/`server.rs` at `0e7d408` for RQ.

| # | Obligation | Label (evidence) | Phase 3 change | Next artifact |
|---|---|---|---|---|
| R1.1 | Initial state: empty or existing database, marker absent, readback `3`, startup barrier | **Argued** (r1 §3.1; source: Proved for an empty database, Argued for an existing one under D3); **Measured** by four lib tests for the start conditions (r1c §0) | none | — |
| R1.2 | Decoding and domain: framing, UTF-8, `Dec`, depth band | **Measured** against `S_A` for R-M1 and the reference: 32,354 steps, 0 disagreements (r1 §8); **Argued** for R1.2a under TLS (R-M2) | Re-measured at `e558871` by the scout and independently by the critic, CPython 3.13.18: identical counts (logs in workspace scratch, **not committed**) | R1-N1: drive R-M2 and the reference process against `S_A` with recorded chunk sequences (needs `s_a.frame` to take a chunk sequence) |
| R1.3 | Authorization: pin guard G0, key binding G4 | **Argued** (r1 §3.3; the D1 key-binding lemma's source label is Proved); G0 never driven against `S_A` | none | R1-N1 (G0 needs R-M2) |
| R1.4 | Transition correspondence (protocol check, `storable`, store rule) | **Argued** (r1 §3.4; store-rule lemma source: Proved; the SQLite step rests on S-SQL) | none | R1-N3: TLA+ guard-order model (r1 §6 route 1) |
| R1.5 | A rejection preserves state | **Argued** (r1 §3.5, r1c §4.9; source: Proved under E1, S-SQL / at `S_Q`) | none | — |
| R1.6a | Exact replay: state unchanged, identical bytes | **Argued** (r1 §3.6; r1c §4.9 R1.6a-Q; source: Proved for the pure transition and at `S_Q`) | none | — |
| R1.6b | The replay receipt equals `S_A`'s `receipt(k, v)` | **Argued** (rests on R1.7's encoder lemma) | none | R1-N2 below |
| R1.7 | Observation correspondence over `O_semantic` (encoders, Ed25519) | **Measured** against `S_A`: 23,560 steps P = R = `S_A`, 8,792 Python-only, 36,848 signature checks (r1 §8); **Argued** beyond these inputs; A-Ed an assumption | Re-measured as R1.2 (not committed) | R1-N2: exhaustive per-code-point encoder check (0x110000 code points) against `s_a.E_str` |
| R1.8 | Integer domain and overflow | **Argued** (r1 §3.8; source: Proved) | none | — |
| I1-I5, I2″ | Invariants at `S_A`; I2″ one signed tuple per `(k, h, s)` over every receipt | **Argued** (r1 §4; source: Proved at `S_A`); I2″ over `S_Q` runs **Measured (model)**: 400 traces, 60,000 events, 0 violations; dishonest power losses break it (r1c §8; reproduced by scout and critic, not committed) | none | — |
| H2 | An unauthorized connection changes nothing and gets no receipt | **Argued** (r1 §1.9; source: Proved at `S_A`) | none | R1-N1 |
| CI-0 | An empty-digest receipt never counts as backing | **Argued** (r1 line 1161 says "No test pins it"; stale: `TestCI0`, four tests, `verification/test_witness_m2_interop.py` line 1202, gate 9 evidence in `docs/research/probes/witness-m2/README.md`) | Staleness found (scout §7, critic V3); no run recorded in phase 3 | Record a run of `TestCI0` with its log, then label **Measured** for the pinned client |
| Theorem R1 | R1.1 to R1.8 over `O_semantic` | **Argued** (r1 §2.4) | none | — |

### 1.2 The witness store at the code (`r1c-quarantined-store.md` §0, pin `0e7d408`; HEAD differs, see the note below)

| # | Obligation | Label (evidence) | Phase 3 change | Next artifact |
|---|---|---|---|---|
| RQ.1 | `α_Q` well defined; critical sections linearize; each crash point maps to `S_Q` | **Argued** (r1c §5) | none | R2-N1: crash-cut records → `S_Q` conformance (R2.2) |
| RQ.2 | Q-STABLE | **Argued** at the code (source: Proved at `S_Q`); **Measured** by lib tests | none | — |
| RQ.3 | Q-NOSIGN | **Argued** at the code (mutex argument; source: Proved at `S_Q`) | none | — |
| RQ.4 | Q-NOWRITE | **Argued** and **Measured** for ADVANCE; QUERY was finding F1 at `0e7d408`, fixed in `911e485` (`guard:quarantine_before_read`, `store.rs` line 742 at HEAD) | none | R2-N2: set `s_q.QUERY_HEALTH_FIRST` to the merged order (it still defaults to `False`, `s_q.py` line 52) |
| RQ.5 | Q-RESTART | **Argued** at the code; **Measured** by lib tests | none | — |
| RQ.6 | RA | → **R2.4** | — | — |
| RQ.7 | SEQ: CommitSuccess → BarrierSuccess → AuthorizeReceipt → Sign → Emit | **Argued** at the code (source: Proved at `S_Q`) | none | — |
| RQ.8 | L-H and R-abs | **Argued** with the restart premise (source: Proved at `S_Q`); `D` is R_power → **R2.3** | none | — |
| RQ.9a | One-step fail-closed inclusion of `S_Q` in `S_A` | **Argued** at the code (source: Proved at `S_Q`) | none | — |
| RQ.9b | Run-level simulation `S_Q` → `S_A` (`X_A = D`, one-request buffer) | **Argued** with the restart premise; **Measured (model)** by `RUN_REFINE` over 60,000 events (r1c §8) | none | — |
| RQ.10 | I2″ over `S_Q` runs | as I2″ above | none | — |
| RQ.11 | R1.6a-Q | **Argued** at the code (source: Proved at `S_Q`) | none | — |
| RQ.12 | TX and Q0 | **Argued** at the code (source: Proved at `S_Q`) | none | — |

Note on pins: R1c's code lines are at `0e7d408`; five later commits changed
`kernel/woven-witness/src/` (`911e485`, `8bf39b8`, `aca351e`, `cdea2bc`, `0237b2d`). The R1c
review's minors n1 to n4 are unaddressed (scout §2.2, critic V4).

### 1.3 The validator signer (R1-SIGNER, new in phase 3: `r1-signer.md`)

Abstract side: one honest validator of `WovenP2_Core.tla`, the fence client of
`WitnessFence.tla` (`Back`, `StartExact`), and `SignerIface` (§3). Concrete side: the pinned
runner's validator path (effect order in `docs/research/m4/architecture-preparation.md` §3.1);
the Rust signer of M4 does not exist.

| # | Obligation | Label (evidence) | Phase 3 change | Next artifact |
|---|---|---|---|---|
| R1-S.0 | Abstraction function `α_S` from the signer's database and memory to the core's local state and the fence copy's state | **Open** | stated (`r1-signer.md` §2) | write `α_S` as a table over M4-A §3.1 rows D1 to D7 |
| R1-S.1 | Vote-rule refinement: each signed vote is a core honest action from `α_S` of the previous state | **Open** (Specified by the core; no mapping from the reference or P5 to the core is checked, `docs/research/probes/s1-induction/proof.md` "Refinement") | stated | a per-run monitor of recorded votes against the core's honest actions |
| R1-S.2 | Slot discipline: one signature per slot, slots in signing order, across crashes | Reference: **Argued** by reading (M4-A §3.1 P3, D6). Target: **Open**. The interface clause itself is consistent with the core's honest validators (R3-C.1, **Model-checked within bounds**, a consistency check, not a check of any signer) | stated; consistency check added | the R1-S.1 monitor checks it too |
| R1-S.3 | Crash and resume map to `CrashToQuarantine` and `ResumeIncompleteHeight` | **Open** (Specified by the core) | stated | M4-A decision 3 (signer database durability), then the monitor |
| R1-S.4 | Fence-client refinement: journal first, sign on three exact receipts (`Back`), start-up decision `StartExact` | **Argued** by reading for the reference (`docs/research/woven-maths-current.md` line 399); the exact-target client of `docs/research/probes/fence-limits/fence_search.py` is **Measured** (randomized; 3000, 1500 and 800 schedules, 0 violations, quoted) but not compared with `StartExact` (critic C4) | stated | exhaustive comparison of the reference's start-up decision with a `StartExact` transcription over every four-answer combination (scout R3-N3) |
| R1-S.5 | Closed signing paths: every signature of the key passes R1-S.1 to R1-S.4 | **Open**: in the reference "sign only after three exact receipts" is control flow only (open risk (c) in `.claude/state.json`) | stated | M4 capability boundary CAP-1 to CAP-8 (M4-A §5, Open (proposed)) with its no-bypass checks |
| R1-S.6 | Proposals: proposal signatures cannot break the core's assumptions | **Open** (the core has no proposal message; proposals bypass the fence today, M4-A decision 6) | stated | a written argument that proposals carry no vote |
| R1-S.7 | Message binding: signed bytes determine `(n, h, r, phase, v)`, domain-separated | **Open** (S1's modelling assumption M-AUTH, `docs/research/probes/s1-induction/assumptions.md` §3); the strict verification predicate is Specified (`docs/research/m3/strict-policy.md` §2), its production backend Open (§12 there) | stated | M3-07 boundary; M3-AUTH design |
| R1-S.8 | `seq` strictly increasing in the signing slot along the key's history | **Argued** for the reference (M4-A §3.1 P4) | stated | part of the R1-S.1 monitor |

---

## 2. R2: deployment (R2-DEPLOY, new in phase 3: `r2-deploy.md`)

Abstract side: the premises the models take (`S_Q`'s restart premise, RA, `|B_eff| ≤ 1`, the
anchor's non-rollback, the core's `Byzantine` as the only source of bad signatures). Concrete
side: a deployment. **None exists**, so no row can be Measured on one.

| # | Obligation | Label (evidence) | Phase 3 change | Next artifact |
|---|---|---|---|---|
| R2.1 | R1.9 durable transaction | **Open** as a whole (r1, r1c). Step and order at `S_Q` **Argued** (source: Proved at `S_Q`); R_crash **Measured** by the M2 crash suite (quoted: 75 = 75 + 0 + 0 at `fd9d860`, 75 = 68 + 7 + 0 after D2 at `aca351e`) | interface stated | owner decision on relabelling R1.9 as a composition (scout R2-N3) |
| R2.2 | R1.10 crash and cross-language restart | **Open** as labelled; R_crash and cross-language restart **Measured** against expected states (quoted: interop 55 = 53 + 2 + 0), not against `S_Q` | interface stated | R2-N1 trace conformance to `S_Q` |
| R2.3 | R_power | **Open** ("not measured at all", maths line 1010); Specified (maths §5.13 invariant R; the Rust mitigation) | interface stated | physical power-loss qualification (external) |
| R2.4 | RA and DG-Q (= RQ.6) | **Open** (not deployment-verified; Specified by the owner's post-merge item 3); without DG-Q `S_Q` restarts after a fault: **Measured (model)**, 199 (r1c §8) | interface stated | a DG-Q supervisor design as owner text |
| R2.5 | O-REC recovery contract | **Open** (prose only, r1c §7) | interface stated | a written procedure |
| R2.6 | Failure domains, `|B_eff| ≤ 1` per key, counting correlated events, DG-Q leaks and R_power failures | **Open** at any deployment. Necessity **Model-checked within bounds** in the negative direction with two restorers: a double signature in `formal/witness_fence/results/x_restore.out` (NoConflict violated), and two values certified at one slot with nothing signed in `r3/r3f_out_x_restore.log` (`SignerIface`'s certificate clause fails, §3). Correlated availability **modeled at illustrative rates, not measured** (`docs/research/availability/o13-full.md`) | interface stated; O13-F model added in phase 3 | M4-A §8.2's per-domain requirements as owner text |
| R2.7 | Anchor device (Assumption A) | **Open** (no device selected; OD-14 not closed). The interface is Specified (owner ruling item 4) and its properties S1 to S7 are **Model-checked within bounds (simulator)** per `docs/research/anchoring/advance-anchor-interface.md` §9; that track's fix wave is in progress, so only its sections are cited | A-IF added in phase 3 | hardware adapter and non-rollback qualification |
| R2.8 | Key custody | **Open** (M4-A decision 5; CAP-1 Open (proposed)) | interface stated | owner decision 5 |
| R2.9 | Roster and pins as modelled | **Open** at any deployment (Specified: maths §5.2, core constants) | interface stated | — |
| R2.10 | Time: no clock in fence safety under one generation; the quiet period for generation changes | **Open** at any deployment (Specified: O5 design, `WitnessAnchor.tla` header) | interface stated | — |

---

## 3. R3: fence and core

### 3.1 What was checked in phase 3

Three new modules, each only adding definitions (and, for the chain module, one ghost variable) to an unchanged module:

- `formal/witness_fence/WitnessFenceR3.tla` EXTENDS `WitnessFence.tla` (sha256 `16fe5f95…8ba8c`,
  unchanged). It adds:
  - the constant lemma of R3-FENCE (`QuorumIntersection`, `GoodWitnessInIntersection`), as an
    `ASSUME` that TLC evaluates over every subset of the four witnesses at start-up;
  - **`SignerIface`**, the signer interface of one validator key, over two mapped variables:
    `certBar`, the `(slot, value)` pairs that three witnesses certified (receipts kept in `acc`),
    and `sigsBar`, the pairs the key signed. `IfCertify` adds a pair only if no other value is
    certified at its slot (the quorum barrier). `IfSign` adds a pair only if it is certified
    (the fence's quorum precondition: three receipts) and only at a slot above every slot
    already signed (one signature per slot, slots in signing order). Re-signing a signed pair
    is a stutter. TLC checks `IfSpec` as a `PROPERTY`: the fence refines `SignerIface` under the
    mapping slot = `seq`, value = digest;
  - two invariants: `BaseSigned` (every copy's recorded state is a signed operation or the
    registration) and `PendingExtends` (a pending request extends its copy's recorded state by
    one slot). The chain claim follows from them, NoConflict and `Back` only by an induction;
    it is checked directly by the next module (review M4);
  - `BROKEN_MAP`, two deliberately wrong mappings for the negative controls.
- `formal/witness_fence/WitnessFenceR3Chain.tla` (review fix wave, 2026-12-01) EXTENDS
  `WitnessFenceR3.tla` with one ghost variable `parent`: every pair `<<op, base>>` such that a
  copy held `op` as its pending request while its recorded state was `base` (written by
  `Request` and by `Clone`). It checks `SignedChain` (every signed operation has a parent, and
  each parent of a signed operation at slot `s` is the registration for `s = 1` or a signed
  operation at slot `s - 1`, which NoConflict makes THE one) and `SignedPrefixClosed` (the signed
  slots have no gap), with `IfSpec` under its `ChainSpec`. `ProbeNoSecondSlot` is a reachability
  probe: its violation shows a behaviour that signs at slot 2. The digest of an operation does
  not depend on its parent (`WitnessFence.tla`, `Request`): "chain" here says who requested what
  from which recorded state; that the next operation is the core's honest step from that state is
  premise A3 (§4).
- `formal/formal_p2_corrected/WovenP2_R3Signer.tla` EXTENDS `WovenP2_Core.tla` (sha256
  `59b47c27…4a35`, unchanged). It maps validator `n`'s prevote at round `r` to slot `2r` and its
  precommit to `2r + 1`, and checks as a `PROPERTY` that every honest validator refines the slot
  clauses of `SignerIface` (the certificate clause is the fence's and is hidden on the core
  side, which has no witnesses). `BROKEN_MAP = "merge"` is its negative control. **What this
  establishes:** the interface is no stronger than what the core's own honest validators already
  do, so a signer that refines `SignerIface` is not asked for more than an honest validator
  does. It is a consistency check of the interface. It does not check any signer against the
  core, and with R3-F.3 it does not compose into fence ⊑ core (two refinements into one
  abstraction). The module's header comment (lines 25-30) describes it as a premise of the
  composition; that paragraph is superseded by this section and §4 (the module is not edited,
  because the logs pin its sha256).

Runs: `nice -n 19`, `WORKERS=1`, `timeout 1800`, TLC from the repository's pinned
`tla2tools.jar` (v1.7.4 release, sha256 `936a2620…0e050e88`, prints "TLC2 Version 2.19"). The
fence runs use `formal/witness_fence/run.sh` (the fence directory's harness: `formal/tlc/run.sh`
and `run_core.sh` do not load modules from `formal/witness_fence/`); the core runs use
`formal/tlc/run_core.sh`. Each config is in `r3/` and passed to the harness as
`../../docs/research/refinement/r3/<name>.cfg`; each log is `r3/<name>.log` and starts with the
sha256 of the module, the extended module and the config.

| Run (`r3/<name>`) | Module | Constants that differ | Checks | Distinct states | Depth | TLC time | Result |
|---|---|---|---|---|---|---|---|
| `r3f_x1_f1_liar` | `WitnessFenceR3` | Liars `{w4}`, MaxSeq 1, ALLOW_FRESH, stray, crash, resend | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 2,614,182 | 29 | 9 min 59 s | No error. Complete |
| `r3f_x1_f1_wipe_restore_nofresh` | `WitnessFenceR3` | Wipers = Restorers = `{w4}`, MaxSeq 1, no fresh copy, no stray | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 326,212 | 22 | 1 min 16 s | No error. Complete |
| `r3f_x2_f1_liar_red` | `WitnessFenceR3` | Liars `{w4}`, MaxSeq 2; single live; no crash, resend, fresh copy or stray | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 10,056 | 21 | 3 s | No error. Complete (fix wave) |
| `r3f_x2_f1_liar_twolive_crash` | `WitnessFenceR3` | Liars `{w4}`, MaxSeq 2; two live copies at once; crash on; no resend, fresh copy or stray | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 166,388 | 24 | 50 s | No error. Complete (fix wave) |
| `r3f_x2_f1_wipe_restore_twolive_crash` | `WitnessFenceR3` | Wipers = Restorers = `{w4}`, MaxSeq 2; two live copies at once; crash on; no resend, fresh copy or stray | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 1,420,524 | 27 | 10 min 06 s | No error. Complete (fix wave) |
| `r3fc_x2_f1_liar_red` | `WitnessFenceR3Chain` | as `r3f_x2_f1_liar_red` | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec`, ParentTypeOK, SignedChain, SignedPrefixClosed (under `ChainSpec`) | 10,056 | 21 | 3 s | No error. Complete (fix wave) |
| `r3fc_x2_f1_liar_twolive_crash` | `WitnessFenceR3Chain` | as `r3f_x2_f1_liar_twolive_crash` | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec`, ParentTypeOK, SignedChain, SignedPrefixClosed (under `ChainSpec`) | 166,388 | 24 | 54 s | No error. Complete (fix wave) |
| `r3fc_x2_f1_wipe_restore_twolive_crash` | `WitnessFenceR3Chain` | as `r3f_x2_f1_wipe_restore_twolive_crash` | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec`, ParentTypeOK, SignedChain, SignedPrefixClosed (under `ChainSpec`) | 1,420,524 | 27 | 10 min 44 s | No error. Complete (fix wave) |
| `r3f_x1_f1_wipe_restore` | `WitnessFenceR3` | Wipers = Restorers = `{w4}`, MaxSeq 1, ALLOW_FRESH, stray | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 7,030,092 at the last progress line | — | about 27 min (started 01:05:38, last progress 01:32:51) | **No result**: stopped by a container restart before the 30-minute cap; no violation reported |
| `r3f_x2_f1_liar_nofresh` | `WitnessFenceR3` | Liars `{w4}`, MaxSeq 2, no fresh copy, no stray; crash and resend on | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 4,475,035 | — | 30 min (cap) | **No result** (30-minute cap) |
| `r3f_x2_f1_wipe_restore_nofresh` | `WitnessFenceR3` | Wipers = Restorers = `{w4}`, MaxSeq 2, no fresh copy, no stray; crash and resend on | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 4,979,865 | — | 30 min (cap) | **No result** (30-minute cap) |
| `r3f_neg_quorum2_x1_f1_liar` | `WitnessFenceR3` | `BROKEN_MAP = "quorum2"` (negative control), MaxSeq 1 | TypeOK, BaseSigned, `IfSpec` | 6,829 | 9 | 2 s | **Violated as intended**: `IfSpec` (`IfCertify` uniqueness, a 2 + 2 split at slot 1) |
| `r3f_neg_reverse_x2_f1_liar_nofresh` | `WitnessFenceR3` | `BROKEN_MAP = "reverse"` (negative control), MaxSeq 2 | TypeOK, BaseSigned, `IfSpec` | 7,390 | 11 | 3 s | **Violated as intended**: `IfSpec` (order clause, `Back` at slot 2) |
| `r3f_neg_reverse_x2_f1_liar_red` | `WitnessFenceR3` | `BROKEN_MAP = "reverse"` on `r3f_x2_f1_liar_red` (negative control) | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec` | 880 | 11 | 1 s | **Violated as intended**: `IfSpec` (order clause, `Back` at slot 2) (fix wave) |
| `r3fc_probe_x2_f1_liar_twolive_crash` | `WitnessFenceR3Chain` | as `r3f_x2_f1_liar_twolive_crash`, plus the probe | TypeOK, NoConflict, NoConflictBacked, SignedBacked, BaseSigned, PendingExtends, `IfSpec`, ParentTypeOK, SignedChain, SignedPrefixClosed (under `ChainSpec`), `ProbeNoSecondSlot` | 2,354 | 11 | 1 s | **Probe violated as intended**: slot 2 is signed (`signed = {(1, a), (2, a)}`), so the order and chain clauses are exercised (fix wave) |
| `r3f_out_x_restore` | `WitnessFenceR3` | Restorers `{w3, w4}`: two faulty witnesses, outside `|B| <= 1`; MaxSeq 2, single live, no crash or resend | TypeOK, BaseSigned, `IfSpec` | 74,749 | 14 | 13 s | **Violated as expected** outside the assumption: `IfSpec`'s certificate clause only: `(1, a)` and `(1, b)` each hold three receipts and nothing is signed. The double signature with two restorers is the base run `formal/witness_fence/results/x_restore.out` (NoConflict violated, 16 states) |
| `r3c_1x1_crash` | `WovenP2_R3Signer` | Warp `{w1}`, Weft `{e1}`, no Byzantine, Rounds `{0, 1, 2}`, crash on | `Inv`, `IfSpec` | 1,061,028 | 21 | 2 min 42 s | No error. Complete |
| `r3c_4x1_byz_r2_crash` | `WovenP2_R3Signer` | 4 + 1, Byzantine `{w4}`, Rounds `{0, 1}`, crash on | `Inv`, `IfSpec` | 10,577,462 | — | 30 min (cap) | **No result** (30-minute cap) |
| `r3c_neg_merge_1x1_crash` | `WovenP2_R3Signer` | `BROKEN_MAP = "merge"` (negative control) | `Inv`, `IfSpec` | 17 | 3 | 1 s | **Violated as intended**: `IfSpec` (a prevote of v1 then a precommit of Nil at slot 0) |

Distinct states, depth and time are copied from each log's final lines ("Finished in"; a run with no
result reports its last progress line). "No result" is never a pass. The fix-wave runs
(2026-12-01) were made with `cd formal/witness_fence && WORKERS=1 nice -n 19 timeout 1800
./run.sh <module> ../../docs/research/refinement/r3/<name>.cfg`; their log headers record that
command and the sha256 of the modules, the config and the jar. Their MaxSeq-2 configs follow the
review's scratch runs (`.superpowers/sdd/2026-11-30-phase3/r123-review.md`), whose counts they
reproduce.

### 3.2 Register

| # | Obligation | Abstract side | Concrete side | Label (evidence) | Phase 3 change | Next artifact |
|---|---|---|---|---|---|---|
| R1.11 | Concurrency at one witness: a serial order through `T_A` reproduces every observed outcome | `T_A` | Rust M2 witness under overlapping connections | **Measured** relative to `verification/witness_m2/history.py`'s own `store_rule`, which is checked only against the reference (critic C6), not against `s_a.store_rule`; real time (R16) **Measured**, partial (39 of 57 classes recurred, 18 untested; quoted) | none | compare `history.store_rule` with `s_a.store_rule`; a concurrent-store model (scout R2-N4, R3-N4) |
| R1.12 | Witness ⊑ the fence's witness action: refusal or quarantine ↦ non-delivery, receipt ↦ `Deliver` with `ok`; the `(h, seq)` fold stated as an adversary-side over-approximation | `WitnessFence.tla` `Accepts`, `Stored`, `Deliver` | `S_A`, `S_Q`; the Rust and Python witnesses | **Open, no artifact** (r1 §3.9; r1c §10 item 1). The fence's own correspondence to the code "rests on reading" (maths line 399) | none: the phase 3 check starts at the fence model | scout R3-N2: `WitnessSA.tla` (componentwise order, health, QUERY) refining a per-witness projection of the fence; owner choices on the mapping (scout §8 item 3) |
| R3-F.1 | Quorum intersection: `|Q1|, |Q2| ≥ 3` of 4 ⇒ `|Q1 ∩ Q2| ≥ 2`; with `|B| ≤ 1`, `(Q1 ∩ Q2) \ B ≠ {}` | the 3-of-4 argument (maths §5.3) | the four witnesses of a key | **Model-checked within bounds**: evaluated by TLC over every subset of four witnesses (the whole finite domain), `ASSUME` of `WitnessFenceR3.tla`, every `r3f_*` log | **moved** from Argued (maths §5.3 lines 253-257) | — (n = 4 is the deployed size; other sizes would need a new constant) |
| R3-F.2 | Fence safety: `NoConflict`, `SignedBacked`, `NoConflictBacked` | — | `WitnessFence.tla` | **Model-checked within bounds**: complete for one faulty witness and one operation per copy (`formal/witness_fence/README.md`, 2,614,182 and 15,797,830 states, quoted); not complete at two operations; violated with two faulty witnesses | re-checked inside the R3-F.3 runs | — |
| R3-F.3 | **The fence refines `SignerIface`**: certification has a per-slot barrier; only certified pairs are signed; one signature per slot; slots in signing order; the signed history is a chain (`SignedChain`, `SignedPrefixClosed`) | `SignerIface` (`WitnessFenceR3.tla`) | `WitnessFence.tla` with `EXACT` (change 35) and digest binding, two signer copies (clone, fresh, both live at once), crash, resend, stray registration, late and lost messages | **Model-checked within bounds**, one faulty witness throughout. At one operation per copy (where the order clause reduces to NoConflict and the chain has length one): complete for a liar with fresh copies, stray registration, crash and resend (`r3f_x1_f1_liar`) and for a wipe-and-restore witness without fresh copies (`r3f_x1_f1_wipe_restore_nofresh`). At two operations per copy, where the order and chain clauses bite: complete in reduced configs without fresh copies, stray registration or resend, for a liar with a single live copy (`r3f_x2_f1_liar_red`), and for a liar or a wipe-and-restore witness with two live copies at once and crash (`r3f_x2_f1_liar_twolive_crash`, `r3f_x2_f1_wipe_restore_twolive_crash`), each also with the chain module (`r3fc_*`). The probe `r3fc_probe_*` shows slot 2 is signed; `reverse` fails at MaxSeq 2 in both reduced and fuller configs; `quorum2` fails; two faulty witnesses fail the certificate clause (`r3f_out_x_restore`). **No result** for MaxSeq 2 with resend on (`r3f_x2_*_nofresh`) and for wipe-and-restore with fresh copies at MaxSeq 1 | **new artifact**; order and chain clauses checked at MaxSeq 2 in the fix wave | complete runs at MaxSeq 2 with resend, fresh copies and the stray registration (each of those runs reached the 30-minute, one-worker cap; more workers or memory, or a symmetry or view reduction, would be needed); then R1.12 |
| R3-F.4 | Conflict covers operation identity, generation, height, signing slot and permitted progression; delayed evidence, generation changes and exact-target authorization covered; O5.1 not assumed | as R3-F.3 | as R3-F.3 | Under the new mapping: operation identity (digest), height and slot (folded into `seq`; the fold is adversary-side for the code's componentwise order, **Argued**, r1 R1.12), permitted progression (`Accepts`), delayed evidence (messages late, resent or lost) and exact-target authorization (`EXACT = TRUE`) are **Model-checked within bounds** (R3-F.3); O5.1 is not assumed (`WitnessFence.tla` has no recovery). **Generation changes: Open under the mapping.** They exist only in `WitnessAnchor.tla` (re-enrolment under generation 1), whose own invariants are **Model-checked within bounds** (`an1_liar_replace`, complete, 37,618,856 states, quoted), not under `SignerIface` | coverage stated | `WitnessAnchorR3`: a generation-scoped certificate (`Backed` counts current generations, so certification can be withdrawn; `SignerIface`'s monotone `cert` would need a generation index); its complete run took 24 min at three workers, beyond this phase's one-worker, 30-minute runs |
| R3-C.1 | **The core's honest validators keep the slot clauses of `SignerIface`** (a consistency check of the interface: it asks nothing an honest validator does not already do; it checks no signer against the core and is not a premise of R3-C.2) | `SignerIface` without the certificate | `WovenP2_Core.tla` honest validators, crash and resume | **Model-checked within bounds** for one validator per axis, no Byzantine, `Rounds = {0, 1, 2}`, crash on (`r3c_1x1_crash`, complete, 1,061,028 distinct states, no error). At 4 + 1 with one Byzantine Warp validator, `Rounds = {0, 1}`, crash on: **No result** (`r3c_4x1_byz_r2_crash`, stopped at the 30-minute cap after 10,577,462 distinct states, no violation found). The broken mapping `merge` violates `IfSpec` (`r3c_neg_merge_1x1_crash`, 17 states) | **new artifact** (consistency check) | a run with `CRASH_ENABLED` and three rounds at more than one validator per axis |
| R3-C.2 | **R3-CORE composition**: witness authorization safety and signer refinement imply an honest signing history, over every signing path | the message set of one honest core validator | a validator key with any number of signer copies behind the fence | **Argued** (§4), on premises A1 to A5, all Open or resting on Open rows (R2.6, R1.12, R1-S.0 to R1-S.8, R3-F.4, per-height composition), and on R3-F.3 and the chain check (Model-checked within bounds). R3-C.1 is a consistency check of the interface, not a premise. So **Open** as an end-to-end claim | **new**: the argument is written; its one model-level step (R3-F.3 with the chain) is checked | close R1.12, R1-S.0 and R1-S.1 first |
| R3-C.3 | Signer client code ⊑ `StartExact`/`Back` | `WitnessFence.tla` | the reference's `verify_continuity`, `_two_phase_vote` | = R1-S.4 | — | = R1-S.4 |
| R3-C.4 | Consensus implementation ⊑ the core: the reference P5 testnet and rev3 against `WovenP2_Core.tla` | `WovenP2_Core.tla` | `verification/run_p5_multiheight_testnet.py`; `verification/run_p3_p4_rev3_suite.py` | **Open, no artifact** for the core (`proof.md`, "Refinement"). The rev3 gate P3 `RefinementMonitor` is **Measured** per run against its own abstract signer, not the core; gate P3 stays OPEN (critic C2) | listed (critic C3) | as R1-S.1 |
| R3-C.5 | The core's safety itself (agreement, quorum barrier) | — | `WovenP2_Core.tla` | **Argued** (S1 repository proof P, independently reviewed; P08 and P10 written; `docs/research/probes/s1-induction/assumptions.md` §5) and **Model-checked within bounds** (`formal/tlc/README.md`; `p10/`). Nothing mechanically checked | S1 track (not this register's) | the S1 mechanization |

Scope notes:
- The anchored witness (protocol 3, O5) is outside R1 (r1 §4: its receipts "need their own
  statement"). R3-F.4 lists what is checked of it.
- The liveness refinement `Spec_L ⇒ Spec` (TLC `PROPERTY CoreSpec`, `docs/research/liveness/`)
  exists and is research only under the owner's ruling (6); it is not an R1 to R3 obligation
  (critic C3).
- The core of S1 is one height with a fixed roster; the fence folds heights into `seq`. The
  composition is per height.

---

## 4. R3-CORE: the composition argument (Argued)

**Claim.** Fix a validator key `k` with core identity `n`, its four witnesses, and one height.
Assume (each premise's status is given inline; **every premise is Open or rests on an Open row**,
so the claim is Argued as a step and Open end to end):
- (A1) `|B_eff| ≤ 1` among `k`'s witnesses at all times (R2.6). **Open** at any deployment.
- (A2) every witness outside `B_eff` refines the fence's witness action (R1.12). **Open, no
  artifact.**
- (A3) every signature made with `k` is made by a fence copy's `Back` (R1-S.5), and the copies
  run the core's honest step on the **whole** local state of `n`: the abstraction function
  `α_S` maps each copy's recorded state to all of `curRound`, `step`, `lockedVal`,
  `lockedRound`, `rMaxSigned` and `pvProofHist` (R1-S.0), and each copy's next operation is the
  core's honest step from `α_S` of the recorded state it requests from (R1-S.1, R1-S.3). Also
  `seq` is strictly increasing in the core slot (R1-S.8) and the signed bytes bind
  `(n, h, r, phase, v)` (R1-S.7). **Open** (R1-S.0, R1-S.1, R1-S.3, R1-S.5, R1-S.7) and
  **Argued** for the reference only (R1-S.8).
- (A4) one witness generation: no witness of `k` is re-enrolled during the height. **Open
  under the mapping** (R3-F.4); generation changes are checked only by `WitnessAnchor.tla`'s
  own invariants.
- (A5) per-height composition: the core is one height with a fixed roster (S1's M-ROSTER), and
  the fence folds `(h, seq)` into one ordered `seq`. The claim is per height; carrying the
  honest-history property across height advances (which are witness writes with no validator
  signature, M4-A §3.2) is **Open**.

Then the set of votes signed with `k` at that height is the vote set of one honest core
validator, so the core's honest-validator premises (`Inv_SingleSlotUniqueness`,
`Inv_RoundDiscipline`, the lock rules) hold for `n`, and the core's safety results (R3-C.5) apply
with `n ∈ Honest`.

**Argument.**
1. By (A1), (A2) and (A4), the witnesses' behaviour is one the fence model allows, with at most
   one faulty witness and one generation. R3-F.1 gives a good witness in every pair of quorums.
2. By R3-F.3 (Model-checked within bounds at the constants of §3.1, including complete runs at
   two operations per copy in the reduced configs), every behaviour of the fence refines
   `SignerIface`: the pairs `k` signs have one value per slot, appear in strictly increasing slot
   order, and are certified by three witnesses with no competing certified value at their slot.
   A re-signature of a signed pair is the same message.
3. By `SignedChain` and `SignedPrefixClosed` (`WitnessFenceR3Chain.tla`, same constants), the
   signed slots are `1..m` and each signed operation at slot `s + 1` was requested by a copy
   whose recorded state was a signed operation at slot `s`, which by step 2 is THE signed
   operation at slot `s`. So the signed history is one chain `op_1, op_2, …`, each requested
   from its predecessor, whichever copy requested it. The fence gives no more than this: the
   content of `op_{i+1}` does not depend on `op_i` in the model.
4. By (A3), each `op_{i+1}` is the core's honest step from `α_S` of `op_i`'s recorded state,
   which is the whole local state of `n` after `op_i`. This is what makes a takeover honest. A
   clone that takes over is **not** the core's crash and resume: `ResumeIncompleteHeight`
   discards the in-memory state and resumes only at a round above `rMaxSigned`
   (`WovenP2_Core.tla` line 219), while a clone whose recorded state is a prevote at round `r`
   may precommit at `r`. Under (A3) the clone continues from the full state, so its step is the
   step the original copy would have taken: the core run is the original validator's run with
   no crash at that point. A copy that really crashed and restarts through the signer's own
   recovery is R1-S.3 (Open). A stale copy cannot add a new pair (step 2); it can only repeat
   one.
5. So, under A1 to A5, the chain is a run of one honest core validator. R3-C.1 adds no premise
   here: it shows only that `SignerIface` asks nothing that the core's honest validators do not
   already do (a consistency check of the interface).

**Every signing path** (owner ruling item 7). Votes: through the fence (above). Proposals: not
fenced; the core has no proposal message, so they are outside the premises it uses; R1-S.6 is
Open. Height advance, registration and start-up repair: witness writes with no validator
signature (M4-A §3.2, §3.3). Witness receipts: witness keys, not `k`. Any other path: excluded
only by R1-S.5, which is Open.

**Gaps.** The fence model folds heights and lock fields into `(seq, digest)`; that the recorded
state carries the whole local state is premise A3. The checks are bounded: complete runs reach
one operation per copy in the full model (two copies, crash, resend, stray registration) and two
operations per copy only in the reduced configs of §3.1 (no fresh copy, no stray registration,
no resend); runs at two operations in the fuller model gave no result. One faulty witness
throughout. "No result" is not "safe". Generation changes are not under the mapping (A4,
R3-F.4).

---

## 5. Concerns

- The register's labels differ from its sources where a source says "Proved": here those are
  **Argued**, pending the owner's promotion to "reviewed proof within stated assumptions" where
  an independent review exists (post-merge ruling item (5); critic C5). The sources are not
  edited.
- Where R1 to R3 and the layer names are defined by the owner outside the repository is not
  recorded (critic C1). This register uses the ruling's names only.
- "R1" to "R4" also name the M2 implementation rulings, "R2" a kernel-design risk row, and "L1"
  the late-lock liveness work (critic C7). Here R1 to R3 mean only the layers above.
