# M3-MIXED: strict-node harness, mixed verification policies on P5 clusters (2026-12-05)

The owner's choice of 2026-12-05 for the next M3 integration item: the strict-node harness.

- **Research only.** No runtime change, no freeze lifted. Production remains NO-GO.
- **The harness.** Real P5 loopback clusters run with a per-node Ed25519 verification policy. One
  member signs R = identity.
- **What is measured:**
  - cross-node verdict disagreements;
  - conflicting commits;
  - heights reached;
  - which commit certificates hold the Byzantine vote.
- **What is tested:** a candidate cut-over rule, with the verification policy pinned per epoch.

Files:

- Suite: `verification/test_ed25519_strict_mixed.py` (11 tests).
- Node: `verification/ed25519_strict/strict_node.py`.
- How to run: stdlib only, `python3 -I`, never `-O`.
- It runs in CI (`crypto.yml`, job `strict-ed25519`) and in the verify-kit (step `strict_mixed`).

Labels: **Measured** (a named run on this machine), **Argued**, **Open**.

## 1. How it works

### Node

`strict_node.py` loads the pinned runner through the pinned loader. The runner is
`verification/run_p5_multiheight_testnet.py`, sha256 `7fa457b6…eb9d`, and is not edited.

- **Policy hook.** The node replaces one module global, `ed25519_verify_any`. Every runner path
  verifies through it: runner 795-797, called at 819, 1829 and 2063
  (`../m3-protocol/README.md` §3). The node then runs `run_validator_node(cfg)` unchanged.
- **Policies:**

  | Policy | Verifier |
  |---|---|
  | `legacy` | The runner's own verifier. |
  | `strict` | The canonical boundary's production path, `woven-strict-diff --production`: `admit_public_key`, then `verify`. |
  | `epoch:E` | Strict for VOTE and PROPOSAL bodies of epoch ≥ E; legacy for everything else. |

- **`--identity-r`.** The node's own signatures become R = encode(identity), S = k·a mod L. This
  is the only strict-only signature a member with an honest key can make (M3-PROTO, Argued).
- **Log.** The node logs every verification call with:
  - the input hash (sha256 over key, bytes and signature);
  - the verdict, the policy and the boundary's reason;
  - the runner call site;
  - whether the answer came from the memo.

### Cluster

The suite starts the pinned runner's own `TestnetRig`: four witnesses, pinned mTLS, and one OS
process per validator.

- **Policy injection.** `start_validator` launches `strict_node.py` with each node's policy. It
  does so through a shim of the module's `subprocess` that is in place only during that call.
- **Shutdown.** After `stop_all`, the harness closes each validator's pipes. The runner does not,
  which caused ResourceWarnings.
- **Disagreement.** A disagreement is an input that two **honest** nodes judged differently. The
  Byzantine node's own verdicts are excluded.

### Scenarios

The base cluster has 8 validators: w1–w4 (Warp) and e1–e4 (Weft). f = 1 per axis, and a quorum
is 3 of 4 on each axis.

| Scenario | R = identity signer | Crashed | Policies |
|---|---|---|---|
| `legacy_all` | w4 | none | all legacy |
| `strict_all` | w4 | none | all strict |
| `mixed` | w4 | none | w1 w2 e1 e2 strict; w3 e3 e4 (and w4) legacy |
| `mixed_honest` (control) | none | none | as `mixed` |
| `epoch_cutover` | w2 | none | 10 validators, all `epoch:2`; roster rotation at height 2 (epoch 1 → 2, the runner's C1): `{w1 w2 w3 w5 / e1 e2 e3 e5}` |
| `follow_legacy` | w4 | w3 | all legacy |
| `follow_strict` | w4 | w3 | all strict |
| `follow_mixed` | w4 | w3 | e1 strict, others legacy |

With w3 down, the only Warp quorum is {w1, w2, w4}, so a commit needs the Byzantine vote.

**Height target.** Each scenario has a target of height 4 and waits at most 20 s. The runner
scales that by its TIME_SCALE. A scenario that does not finish is read after the wait. What is
measured is that nodes did not reach the height within the wait, not that they never would.

## 2. Results (Measured)

The tables below give three repeat runs (`run1.out`, `run2.out`, `run3.out`; `runs.rc` all 0)
and the plain suite run (`suite.out`).

- **Flags.** All runs used `-W error::ResourceWarning`.
- **Scheduling.** The repeat runs ran at `nice -n 19`.
- **Environment.** See `environment.txt`.

Counts of rejections and disagreements depend on message timing and vary between runs. The
qualitative outcomes were the same in every run.

| Scenario | Finished (runs 1/2/3) | Heights reached (honest nodes) | Conflicting heights | Disagreements | Distinct strict rejections | Heights whose commit certificate holds the R-identity signer's vote |
|---|---|---|---|---|---|---|
| `legacy_all` | yes / yes / yes | 4 | none | 0 / 0 / 0 | 0 / 0 / 0 | 0-3 / 0,1,3 / 0-3 |
| `strict_all` | yes / yes / yes | 4 | none | 0 / 0 / 0 | 70 / 77 / 77 | none |
| `mixed` | yes / yes / yes | 4 | none | 11 / 11 / 11 | 44 / 44 / 44 | at legacy nodes 0-3 / 1-3 / 0-3; at strict nodes none |
| `mixed_honest` | yes / yes / yes | 4 | none | 0 / 0 / 0 | 0 / 0 / 0 | (no signer) |
| `epoch_cutover` | yes / yes / yes | 4 | none | 0 / 0 / 0 | 36 / 36 / 27 | 0,1 at every node, in every run |
| `follow_legacy` | yes / yes / yes | 4 | none | 0 / 0 / 0 | 0 / 0 / 0 | 0-3 at every node, in every run |
| `follow_strict` | no / no / no (20.2 s) | 0 | none | 0 / 0 / 0 | 154 / 159 / 158 | none |
| `follow_mixed` | no / no / no (20.2 s) | e1 0; others 4 | none | 10 / 10 / 10 | 10 / 10 / 10 | 0-3 at every legacy node |

- **Seconds to finish.** For the scenarios that finished, between 1.4 and 2.8 s.
- **Counting.** Distinct strict rejections are counted once per honest node and input.
- **Plain suite run.** `suite.out`: 11 tests OK in 87.1 s (line 19 `Ran 11 tests`, line 21 `OK`). In the repeat runs, the measurements are made during `--report`, so their unittest time is under 0.1 s.

The same outcomes held in every run:

- **Safety.** No scenario committed conflicting values at any height.
- **Rejections.** Every rejection by an honest node was a strict-policy rejection at reason
  `R_IDENTITY`. The legacy policy rejected nothing.
- **Uniform policies.** `legacy_all`, `strict_all`, `epoch_cutover`, `follow_legacy` and
  `follow_strict` gave 0 disagreements.
- **Control for the metric.**
  - `mixed_honest` gave 0 disagreements and 0 rejections.
  - `mixed` and `follow_mixed` gave disagreements. Each one is exactly the strict nodes rejecting
    and the legacy nodes accepting.
  - So mixing policies alone causes no disagreement, and the metric does detect the Byzantine
    signer's.
- **Byzantine vote in certificates.**
  - In `follow_legacy` (w3 down), w4's vote is in every commit certificate, at every node and
    every height, in every run.
  - In `legacy_all` and at the legacy nodes of `mixed`, it is in most but not all. In run 2, one
    height (2 in `legacy_all`, 0 in `mixed`) committed on the quorum without w4. With all 8 nodes
    up, that quorum exists.
  - In `strict_all` and at the strict nodes of `mixed`, it is in none. The strict nodes still
    reached height 4 through the other Warp quorum, {w1, w2, w3}.
- **The migration hazard (`follow_mixed`).**
  - The legacy nodes commit heights 0–3 with certificates that need w4's vote.
  - e1, honest and strict, stays at height 0. It rejects those commit certificates at
    `verify_qc_for_roster` hundreds of times per run.
  - So one honest node cannot follow a chain the others have finalised. Safety holds; e1's
    liveness is lost.
- **All strict without a spare quorum (`follow_strict`).** Under the strict view, Warp has two
  faults (w3 crashed and w4 invalid), which exceeds f = 1. Every node stays at height 0. They stop
  uniformly, with no disagreement.
- **The epoch-pinned rule (`epoch_cutover`).**
  - The signer is w2, a member of both rosters.
  - Every node finishes, with 0 disagreements.
  - w2's vote is in the commit certificates of heights 0 and 1 (epoch 1, verified as legacy) and
    in none from height 2 (epoch 2, strict) onwards, at every node.
  - The cut-over took effect at the same height on every node.

## 3. Why mixing does not cost safety (Argued)

1. **Strict-valid ⊂ legacy-valid.** Every signature the boundary accepts, both legacy arms
   accept. This is measured on the corpus (M3-10, `test_ed25519_strict_rust.py`
   `test_rust_accepts_imply_legacy_accepts`) and argued from the policy, which only adds
   clauses.
2. **A rejection is a drop.** Every runner call site treats a failed verification as a message not
   received. The VOTE intake drops the vote (3860); a COMMIT_CERT, lock certificate or proposal
   raises `SignerRejection` and is dropped (3846-3856; COMMIT_CERT at 3867; lock certificates via `learn_lock_cert`, 3728). So a strict honest node
   behaves exactly like a legacy honest node that lost some messages.
3. **nil_on_reject is not a channel.** Change 9's early Nil prevote (3994-4010) is only for a
   stored proposal that the lock rule refuses.
   - A proposal whose signature the node rejects is never stored: intake verifies it first and
     drops it on rejection (3846-3856).
   - `sign_prevote_nil_rejected` verifies the proposal again (3159).
   - A Nil prevote carries no value, so it cannot add to a value certificate.
4. **Safety does not depend on delivery.** The P5 product-quorum safety argument does not depend
   on message delivery. So losing messages, which is all a stricter verifier causes, cannot produce
   conflicting commits.
   - This rests on S1, which is Argued, not mechanized (S1 remains unmechanized).
   - The measured runs are consistent with it.

**Liveness under mixing.** Liveness is not preserved. A strict node needs a quorum without the
R-identity signer, and the legacy nodes do not have to produce one (`follow_mixed`). In fault
terms: under the strict view the signer is a fault. A mixed network is therefore only as live as
if every R-identity signer had crashed, at the strict nodes only.

## 4. The candidate cut-over rule (Argued; Open for the owner)

"The verification policy is pinned per epoch." Every node applies the strict policy to consensus
bodies whose signed epoch is ≥ E and the legacy policy to earlier ones.

- **Why it gives no disagreement.** The choice is a function of the signed bytes alone, so every
  honest node makes the same choice on the same input.
- **What it needs before it can be a rule.** E must be agreed by every node before epoch E starts.
  In the harness E is a command-line constant.
  - In a deployment it would have to be fixed in the certified roster or the epoch-change record
    of epoch E. That is an **Open** owner decision, and it changes the roster format.
- **Scope.** The rule covers only consensus bodies (VOTE and PROPOSAL). Witness receipts and seed
  answers keep the legacy policy in the harness.
  - Moving them needs their own pinned switch-over point, such as the witness protocol version.
    That is **Open**.
- **Bound on the harm.** Before epoch E, an R-identity signer is accepted everywhere. It is a valid
  vote, so it gives no safety harm beyond f. Making such a signature also discloses the signer's
  secret scalar.

## 5. What this does and does not establish

- **Measured:**
  - Per scenario, on loopback clusters of the unedited runner, over three repeat runs plus the
    suite run: the outcomes in §2.
  - With mixed strict and legacy verifiers and an R-identity signer, honest nodes disagree on
    the signer's signatures. There is no conflicting commit, and an honest strict node can be
    unable to follow (`follow_mixed`).
  - With the policy pinned per epoch, there is no disagreement and the exclusion starts at the same
    height everywhere.
- **Argued:**
  - Safety under mixing (§3).
  - The epoch rule's agreement property (§4).
- **Open:**
  - Where E is fixed (roster or epoch record), and the switch-over for receipts and seed answers.
  - Larger clusters, adversarial scheduling, partitions, and more than one R-identity signer.
  - "Not reached within 20 s" is not "never".
  - Hosted CI has not run this suite, and no independent operator has run it.
- **Limits.** No runtime change; the boundary still has no first-party consumer. The pinned runner
  is unmodified. Production remains NO-GO.

## 6. Files and reproduction

- `run1.out`, `run2.out`, `run3.out`: `--report` runs (unittest output, then the table and the
  first disagreements); `runs.rc`.
- `suite.out`: the plain suite, which is cited by the verify-kit.
- `environment.txt`.

To reproduce, from a temp directory. `WOVEN_STRICT_DIFF_BIN` is optional; without it, the suite
builds the boundary with a locked release build.

```
python3 -I -W error::ResourceWarning <repo>/verification/test_ed25519_strict_mixed.py [--report]
```
