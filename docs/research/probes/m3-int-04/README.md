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
- **Tests:** `verification/test_ed25519_strict_policy_node.py`, with 23 function-level tests and 13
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

One other verification runs: the libcrypto backend's self-test at line 715. When the backend is
constructed, it checks RFC 8032 test 1 by calling its own `verify` directly, not through
`ed25519_verify_any`. It accepts no external input.

The node replaces `ed25519_verify_any` with a gate, which acts only inside a context that one of
three wrappers sets: consensus, witness or seed. A call outside a context is refused (`NO_CONTEXT`),
so a runner path that the wrappers miss fails closed instead of falling back.
`test_no_call_reaches_the_verifier_without_a_context` reads the log of every node process of every
wrapped run and finds 0 `NO_CONTEXT` rows. Those processes are honest and Byzantine validators and
the witnesses, in the five wrapped scenarios and both seed runs.

The invariants are not checked from the node's own verdicts. `invariant_violations` re-derives
C_x for every input that an honest node accepted, from the logged bytes:
- **Consensus:** the epoch inside the signed body; the certified roster of that epoch; the signer's
  certified key, which must equal the key used.
- **Witness:** the manifest key set and policy.
- **Seed:** the seed config's peer keys and policy.

It then re-verifies every STRICT-1 acceptance with the independent Python reference (`spec.py`),
not with the node's Rust verifier.

## 2. Measured clusters

The clusters are loopback runs on the runner's own `TestnetRig`, with one node process per
validator and witness. The full output is in `suite.out`, produced by
`python3 -I -W error::ResourceWarning verification/test_ed25519_strict_policy_node.py --report`,
run from a temp dir.

| scenario | outcome (s) | invariant violations | consensus calls (epoch:policy:ok) | witness / seed calls | routed paths |
|---|---|---|---|---|---|
| strict_genesis: STRICT-1 genesis; w4 and e4 sign R = identity; w1 restarted | finished (2.9) | 0 | 1:STRICT-1: 7968 ok, 221 rejected | witness STRICT-1: 407 ok | vote_intake 758, proposal 119, quorum_certificate 288, commit_certificate 6846, lock_certificate 144, recovery 34 |
| legacy_cutover: pinned pre-M3 LEGACY-0 genesis to STRICT-1 epoch 2; w2 signs R = identity; LEGACY-0 manifests, wit4 signs R = identity | finished (2.3) | 0 | 1:LEGACY-0: 4722 ok; 2:STRICT-1: 8027 ok, 45 rejected | witness LEGACY-0: 476 ok | vote_intake 848, proposal 118, quorum_certificate 480, commit_certificate 11078, lock_certificate 270 |
| mutant_consensus_legacy: strict_genesis, every honest node with the `consensus_legacy` bypass | finished (2.0) | **6224** (control) | 1:LEGACY-0: 5475 ok | witness STRICT-1: 360 ok | (the same paths) |
| strict_witness_startup: STRICT-1, all validators honest, wit4 signs R = identity receipts | **stalled**: all 8 validators quarantined, `witnesses_silent`, exit 3 (25.5) | 0 | none | witness STRICT-1: 1947 ok, 649 rejected | none |
| silent_witness_control: the unwrapped runner (no policy node), wit4 stopped | **stalled**: all 8 validators quarantined, `witnesses_silent`, exit 3 (25.3) | n/a | n/a | n/a | n/a |
| seed_strict: anchored; wit3 re-enrolled; wit1 signs R = identity answers | refusal `seed_bad_signature` | 0 | n/a | seed STRICT-1: 1 rejected | n/a |
| seed_legacy: as above, LEGACY-0 seed config | seeded `['wit3']` | 0 | n/a | seed LEGACY-0: 3 ok | n/a |

The counts are per run and vary with timing. The assertions are on sets and zeros, not on counts.

What the tests assert:
- **strict_genesis:**
  - Every consensus path is reached, and only with a STRICT-1 context. The paths are vote intake,
    proposals, quorum certificates, commit certificates, lock certificates and recovery
    re-verification after the restart.
  - No path is unclassified.
  - The rejections are exactly `R_IDENTITY`, from exactly w4 and e4.
  - Each of them is rejected at vote intake: w4 on the Warp axis, e4 on the Weft axis.
  - Neither w4 nor e4 appears as a signer of any commit.
  - All six honest validators reach height 4 with no conflicting commit.
- **Quorum certificates:** a bad vote is dropped at intake, so no certificate carrying one forms in
  the clusters. The function-level `QuorumCertificates` tests call the runner's own
  `verify_qc_for_roster` on an 8-vote PRECOMMIT certificate:
  - with w4's or e4's R = identity vote, STRICT-1 rejects the certificate, and the only refused
    vote is that one, on the `quorum_certificate` path;
  - LEGACY-0 accepts the same certificate;
  - STRICT-1 accepts the all-valid certificate.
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

`strict_witness_startup` and `silent_witness_control` show why. In both, every validator:
- ran;
- waited on its witnesses;
- gave up after the runner's `max_runtime_s`;
- wrote the runner's own status `{"quarantined": true, "witnesses_silent": true}` (lines 3588 to
  3593);
- exited with status 3;
- committed nothing.

No policy node refused to start
(`test_a_rejected_witness_stalls_a_fresh_start_like_a_silent_one`). A witness whose receipts
STRICT-1 rejects therefore behaves like a stopped witness.

The cause is the runner's own start-up rule, not a gate defect (Argued):
- **Change 30** (lines 2965 to 2976): bootstrap registration needs every witness. Until all four
  have stored the registration, the start-up is undecided.
- **Change 23** (lines 2771 and 3005 to 3012): undecided means `continuity_undecided`. The signer
  signs nothing and retries every base timeout until `max_runtime_s` ends.

So STRICT-1 adds no new fault model. It reclassifies an R = identity witness from correct to faulty:
under LEGACY-0 its receipts verify. The runner already needs all four witnesses for a fresh
registration.

**Operational consequence:** migrating a cluster to a STRICT-1 manifest while any witness signs
non-canonical R stops fresh starts. The startup check refuses a non-admitted key in the manifest
(`KEY_NOT_ADMITTED`), but it cannot see how a witness signs with an admitted key. That depends on
the witness software signing canonically, which the runner's honest signer does.

strict_genesis was redesigned with honest witnesses. STRICT witness rejection is measured in
`strict_witness_startup` and covered at function level (`WitnessRouting`).

## 4. Bypass mutations (Measured)

`policy_node.MUTATIONS` plants one bypass for each protected boundary and each sub-check.
`BypassMutations` runs each one in a scenario that holds without it (`breach(None, m)` is False)
and is breached with it (`breach(m, m)` is True).

| mutation | protected property |
|---|---|
| `consensus_legacy` | consensus policy from the certified epoch (also run as a cluster, above) |
| `consensus_genesis_epoch` | the epoch is the signed body's, not the genesis or a caller's |
| `skip_body_binding` | the signed body's domain and signer/proposer field match the call (BODY_MISMATCH) |
| `keyring_key` | the key is the certified roster's, for a member only (NOT_MEMBER, KEYRING_MISMATCH) |
| `skip_key_authorization` | the gate verifies only keys the context authorizes (KEY_NOT_AUTHORIZED) |
| `witness_legacy` | receipt policy from the manifest |
| `skip_manifest_check` | the endpoint must be the manifest's record |
| `claimed_policy` | no peer-supplied policy override |
| `seed_legacy` | seed policy from the seed config |
| `trust_presented_peers` | the seed peer set must be the config's (SEED_CONFIG_MISMATCH) |
| `gate_open` | no permissive fallback outside a context |
| `cache_without_policy` | the memo is keyed by policy first |
| `skip_startup_checks` | refusal before the runner starts |

`skip_startup_checks` is exercised by one startup refusal, a roster that differs from the
certified chain. The other startup refusals have negative tests in `Startup` but no planted
mutation of their own.

## 5. Failing-first record (candid)

`policy_node.py` was drafted before its test file, against the contract in `certified.py`. The
failing-first evidence is therefore:
- the test file run against the tree without the node, which fails at import (`red.out`);
- the thirteen planted mutations, each detected by a test that passes without it;
- the `mutant_consensus_legacy` cluster, in which the audit reports 6224 violations.

The contract review of 2026-12-06 found four places where the first version of this note claimed
more than the tests showed. They are corrected here and in claim c149:
- the stall control could have passed vacuously;
- the NO_CONTEXT check covered only honest validators;
- four sub-checks had no mutation;
- the both-axes check accepted either signer alone.

## 6. Coverage labels (decision 4's list)

| object | status |
|---|---|
| votes, proposals, commit certificates, lock certificates, recovery re-verification | **Measured** in strict_genesis |
| quorum certificates, both axes | **Measured**: routed under STRICT-1 in strict_genesis (288 calls). Rejection of an R = identity vote on either axis is tested at function level (`QuorumCertificates`) |
| witness receipt evidence | **Measured**: strict_witness_startup (STRICT-1 rejection), legacy_cutover (LEGACY-0) |
| seed answers | **Measured**: seed_strict, seed_legacy |
| authenticated caches | **Measured** at function level for the node's own memo, which is keyed by policy first (`GateTests`, `cache_without_policy`). The runner has no cache outside the node: **Modeled**. |
| light clients | **Modeled**: the runner has no consumer. `verify_commit_certificate` in `certified.py` is tested by `LightClientModeled` in `test_ed25519_strict_certified.py`. |
| the epoch-change authorization | **fixture**: the runner produces none, so the harness signs it with the keyring seeds |
| the configuration authority | `RESEARCH_CONFIG_AUTHORITY_SEED`: **fixture, NOT A TRUST ROOT** |

## 7. Not shown

- **Production:** PRODUCTION_NO_GO stands. This is a research wrapper. No live cutover is made
  (M3-CUT-08 HOLD), and G2 stays OPEN.
- **Protocol-2 receipts:** a key whose policy changes across manifest generations cannot be told
  apart from the bytes. This is documented, and the work stopped, in `../m3-int-06/README.md`
  (**Open**, owner decision).
- **Invariant audit scope:** it covers inputs that honest nodes accepted. Byzantine nodes'
  acceptances are not audited; they are logged and contribute to the NO_CONTEXT check.

## Reproduce

    cd "$(mktemp -d)" && python3 -I -W error::ResourceWarning <repo>/verification/test_ed25519_strict_policy_node.py --report

The suite builds the `woven-strict-diff` binary with `cargo build --locked --release -p woven-kernel`
in `kernel/`, or uses the file named by `WOVEN_STRICT_DIFF_BIN`. A run takes about 2 minutes after
the build.
