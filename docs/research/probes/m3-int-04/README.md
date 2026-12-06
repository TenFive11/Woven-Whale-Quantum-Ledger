# M3-INT-04: the policy node routes every Ed25519 verification of the pinned runner (2026-12-06)

Owner ruling of 2026-12-06, decision 4, option (b): a research wrapper over the unedited pinned
runner. Every consensus VOTE, PROPOSAL and QC is routed by `msg.epoch`, and `parse_witness_reply` and
`verify_seed_answers` are routed through the Rust strict boundary. There is no permissive fallback.
The ruling asks for these invariants:

    Accept(x) and P(C_x) = STRICT  =>  StrictVerify(x)
    Accept(x)                      =>  AuthorizedContext(x)

and states that the absence of calls is not sufficient evidence.

- **Node:** `verification/ed25519_strict/policy_node.py`.
- **Contract:** `verification/ed25519_strict/certified.py` (decisions 1 to 3).
- **Tests:** `verification/test_ed25519_strict_policy_node.py`, with 20 function-level tests and 13
  cluster tests.
- **Runner:** `verification/run_p5_multiheight_testnet.py`, loaded by the sha256-checked pinned
  loader and not edited. Its wire bytes and its `Roster` are unchanged; the certified material is a
  sidecar over `pinned_rosters`.

Labels:
- **Measured:** a named test or run in this directory.
- **Argued:** read from source, at the lines cited.
- **Modeled / fixture:** no consumer exists in the runner.
- **Open.**

## 1. How the routing is enforced (Argued, then Measured)

The runner has one verification function, `ed25519_verify_any` (line 795). Its callers are:
- `Ed25519Keyring.verify_hex` (819);
- `verify_seed_answers` (1829);
- `parse_witness_reply` (2063).

The node replaces that function with a gate, which acts only inside a context that one of three
wrappers sets: consensus, witness or seed. A call outside a context is refused (`NO_CONTEXT`), so a
runner path that the wrappers miss fails closed instead of falling back. The measured clusters
have 0 `NO_CONTEXT` rows (`test_no_call_reaches_the_verifier_without_a_context`).

The invariants are not checked from the node's own verdicts. `invariant_violations` re-derives
C_x for every accepted input from the logged bytes:
- **Consensus:** the epoch inside the signed body; the certified roster of that epoch; the signer's
  certified key, which must equal the key used.
- **Witness:** the manifest key set and policy.
- **Seed:** the seed config's peer keys and policy.

It then re-verifies every STRICT-1 acceptance with the independent Python reference (`spec.py`),
not with the node's Rust verifier.

## 2. Measured clusters

The clusters are loopback runs on the runner's own `TestnetRig`, with one node process per
validator and witness. The full output is in `suite.out`, produced by
`python3 -I verification/test_ed25519_strict_policy_node.py --report`, run from a temp dir.

| scenario | finished (s) | invariant violations | consensus calls (epoch:policy:ok) | witness / seed calls | routed paths |
|---|---|---|---|---|---|
| strict_genesis: STRICT-1 genesis; w4, e4 sign R = identity; w1 restarted | yes (3.2) | 0 | 1:STRICT-1: 8762 ok, 200 rejected | witness STRICT-1: 412 ok | vote_intake 790, proposal 116, quorum_certificate 288, commit_certificate 7590, lock_certificate 144, recovery 34 |
| legacy_cutover: pinned pre-M3 LEGACY-0 genesis to STRICT-1 epoch 2; w2 signs R = identity; LEGACY-0 manifests, wit4 R = identity | yes (2.3) | 0 | 1:LEGACY-0: 4623 ok; 2:STRICT-1: 7049 ok, 45 rejected | witness LEGACY-0: 468 ok | vote_intake 904, proposal 115, quorum_certificate 435, commit_certificate 10011, lock_certificate 252 |
| mutant_consensus_legacy: strict_genesis, every honest node with the `consensus_legacy` bypass | yes (2.2) | **6080** (control) | 1:LEGACY-0: 5342 ok | witness STRICT-1: 360 ok | (same paths) |
| strict_witness_startup: STRICT-1, all validators honest, wit4 signs R = identity receipts | **no** (15 s window) | 0 | none | witness STRICT-1: 1155 ok, 385 rejected | none |
| silent_witness_control: the unwrapped runner (no policy node), wit4 stopped | **no** (15 s window) | n/a | n/a | n/a | n/a |
| seed_strict: anchored; wit3 re-enrolled; wit1 signs R = identity answers | refusal `seed_bad_signature` | 0 | n/a | seed STRICT-1: 1 rejected | n/a |
| seed_legacy: as above, LEGACY-0 seed config | seeded `['wit3']` | 0 | n/a | seed LEGACY-0: 3 ok | n/a |

The counts are per run and vary with timing. The assertions are on sets and zeros, not on counts.

What the tests assert:
- **strict_genesis:**
  - Every consensus path is reached, and only with a STRICT-1 context. The paths are vote intake,
    proposals, quorum certificates, commit certificates, lock certificates and recovery
    re-verification after the restart.
  - No path is unclassified.
  - The rejections are exactly `R_IDENTITY`, from exactly w4 and e4: both axes.
  - Neither w4 nor e4 appears as a signer of any commit.
  - All six honest validators reach height 4 with no conflicting commit.
- **legacy_cutover:**
  - The consensus contexts are exactly {(1, LEGACY-0), (2, STRICT-1)}.
  - w2 is accepted at epoch 1 and rejected (`R_IDENTITY`) at epoch 2.
  - w2 appears in no commit at height 2 or later.
  - Under the LEGACY-0 manifest, wit4's receipts are accepted, and the reference confirms that
    StrictVerify rejects them (`R_IDENTITY`). The policy came from the manifest, not from the
    receipt.
- **mutant_consensus_legacy:** the invariant audit reports violations, and every one is either "the
  certified context is STRICT-1" or "StrictVerify rejects". The audit detects a bypass that the run
  itself survives: it finished, with no conflicting commit.
- **seed_strict / seed_legacy:**
  - Under STRICT-1, wit1's R = identity answer is rejected and wit3 is not seeded.
  - Under LEGACY-0, wit3 is seeded.
  - The invariant holds in both.

## 3. Finding: under STRICT-1, a rejected witness stalls a fresh start (Measured)

The first form of strict_genesis also made wit4 sign R = identity receipts. It never started.

- `strict_witness_startup` and `silent_witness_control` show the cause. A witness whose receipts
  STRICT-1 rejects counts as silent. The runner's fresh start then stalls exactly as the unwrapped
  runner does with that witness stopped: in a 15 s window, no validator committed any height
  (`test_a_rejected_witness_stalls_a_fresh_start_like_a_silent_one`).
- This is the runner's own start-up rule, not a gate defect (Argued):
  - **Change 30** (lines 2965 to 2976): bootstrap registration needs every witness. Until all four
    have stored the registration, the start-up is undecided.
  - **Change 23** (lines 2771 and 3005 to 3012): undecided means `continuity_undecided`. The signer
    signs nothing and retries every base timeout.

So STRICT-1 adds no new fault model. It reclassifies an R = identity witness from correct (under
LEGACY-0, where its receipts verify) to faulty, and the runner already needs all four witnesses
for a fresh registration. **Operational consequence:** migrating a cluster to a STRICT-1 manifest
while any witness key signs non-canonical R stops fresh starts. Each witness key must pass strict
admission first. The startup check refuses such a key in the manifest (`KEY_NOT_ADMITTED`), but
cannot detect a witness that signs non-canonically with an admitted key. That needs the witness
software itself to sign canonically, which the runner's honest signer does.

strict_genesis was redesigned with honest witnesses. STRICT witness rejection is measured in
`strict_witness_startup` and covered at function level (`WitnessRouting`).

## 4. Bypass mutations (Measured)

`policy_node.MUTATIONS` plants one bypass per protected property. `BypassMutations` runs each
mutation in a scenario that holds without it (`breach(None, m)` is False) and is breached with it
(`breach(m, m)` is True).

| mutation | protected property |
|---|---|
| `consensus_legacy` | consensus policy from the certified epoch (also run as a cluster, above) |
| `consensus_genesis_epoch` | the epoch is the signed body's, not the genesis or a caller's |
| `witness_legacy` | receipt policy from the manifest |
| `seed_legacy` | seed policy from the seed config |
| `gate_open` | no permissive fallback outside a context |
| `skip_manifest_check` | the endpoint must be the manifest's record |
| `claimed_policy` | no peer-supplied policy override |
| `cache_without_policy` | the memo is keyed by policy first |
| `skip_startup_checks` | refusal before the runner starts |

## 5. Failing-first record (candid)

`policy_node.py` was drafted before its test file, against the contract in `certified.py`. The
failing-first evidence is therefore:
- the test file run against the tree without the node, which fails at import (`red.out`);
- the nine planted mutations, each detected by a test that passes without it;
- the `mutant_consensus_legacy` cluster, in which the audit reports 6080 violations.

## 6. Coverage labels (decision 4's list)

| object | status |
|---|---|
| votes, proposals, both QC axes (Warp and Weft), commit certificates, lock certificates, recovery re-verification | **Measured** in strict_genesis |
| witness receipt evidence | **Measured**: strict_witness_startup (STRICT-1 rejection), legacy_cutover (LEGACY-0) |
| seed answers | **Measured**: seed_strict, seed_legacy |
| authenticated caches | node memo keyed by policy first: **Measured** at function level (`GateTests`, `cache_without_policy`). No cache outside the node exists in the runner: **Modeled**. |
| light clients | no consumer in the runner. `verify_commit_certificate` in `certified.py` is **Modeled** (`LightClientModeled` in `test_ed25519_strict_certified.py`). |
| the epoch-change authorization | the runner produces none. The harness signs it with the keyring seeds: **fixture**. |
| the configuration authority | `RESEARCH_CONFIG_AUTHORITY_SEED`: **fixture, NOT A TRUST ROOT** |

## 7. Not shown

- **Production:** PRODUCTION_NO_GO stands. This is a research wrapper. No live cutover is made
  (M3-CUT-08 HOLD), and G2 stays OPEN.
- **Protocol-2 receipts:** a key whose policy changes across manifest generations cannot be told
  apart from the bytes. It is documented and stopped in `../m3-int-06/README.md` (**Open**, owner
  decision).
- **Timing:** the stall window (15 s) bounds what was observed. It does not prove the stall lasts
  forever. The argued cause is the runner's rule above.

## Reproduce

    cd "$(mktemp -d)" && python3 -I <repo>/verification/test_ed25519_strict_policy_node.py --report

The suite builds the `woven-strict-diff` binary with `cargo build --locked --release -p woven-kernel`
in `kernel/`, or uses the file named by `WOVEN_STRICT_DIFF_BIN`. A run takes about 80 s after the
build.
