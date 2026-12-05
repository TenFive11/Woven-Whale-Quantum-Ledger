# M3-PROTO: protocol-level adversarial tests over every verification path (2026-12-05)

Owner request of 2026-12-05 (integration checklist item 3): invalid-policy signatures over each
protocol path's actual signed bytes, with valid surrounding context; rejection at the signature told
apart from incidental earlier rejection; positive controls; a bypass control.

Suite: `verification/test_ed25519_strict_protocol.py` (stdlib only, `python3 -I`, never `-O`).
It runs in CI (`crypto.yml`, job `strict-ed25519`) and in the verify-kit (step `strict_protocol`).

Labels: **Measured** (a named run on this machine), **Argued**, **Open**.

## 1. What is tested

First-party Rust only signs; every protocol path that verifies an Ed25519 signature is in the pinned
P5 runner (`verification/run_p5_multiheight_testnet.py`, sha256 `7fa457b6…eb9d`, unchanged). The
suite loads it through the pinned loader and calls each path with its own signed bytes and a valid
context:

| Path | Runner call | Path's own signature rejection |
|---|---|---|
| `proposal` | `verify_proposal` (proposer signature) | `Invalid proposer Ed25519 signature` |
| `proof_certificate` | `verify_proposal` with `valid_round >= 0` (the proof's votes) | `Invalid vote in QC` |
| `lock_certificate` | `verify_lock_cert` | `Invalid vote in QC` |
| `commit_certificate` | `verify_qc_for_roster`, kind PRECOMMIT | `Invalid vote in QC` |
| `vote_intake` | `vote_fits_certificate`, then `Ed25519Keyring.verify_hex` | `verify_hex` False |
| `receipt_p2`, `receipt_p3` | `parse_witness_reply` (protocol 2; protocol 3 at generation 1) | `None` |
| `seed_answers` | `verify_seed_answers` | `seed_bad_signature` |

- **Network intake.** `vote_intake` calls the two functions of the VOTE intake directly, with its
  arguments. The node loop itself needs a network and is not run.
- **Certificates.** Each certificate holds exactly 3 Warp + 3 Weft votes, the product quorum, so
  the Byzantine vote is needed.
- **Arms.** Each path runs under both legacy arms of the runner, pure Python and libcrypto. The arm
  is selected by setting the loaded module's `_LIBCRYPTO` for the call. The same key, bytes and
  signature then go to the canonical boundary's production path (`woven-strict-diff --production`).

### Adversary (Argued)

- **Keys.** An attacker cannot choose a key: validator keys are derived from ids, and witness keys
  are pinned. The feasible adversary is a Byzantine member that signs with its own honest key, which
  is prime-order and canonical.
- **The only strict-only signature.** For such a key the cofactorless equation puts R in the
  prime-order subgroup. So the only signature that legacy verification can accept and the policy
  rejects is R = encode(identity) with S = k·a mod L.
- **Further cases.** `R_negzero` (sign bit set), `R_y_plus_p` (y = 1 + p) and `S_plus_L` show
  where each verifier rejects. `other_member` (another member's valid signature over the same
  bytes) is the non-policy negative.
- **Out of scope.** Signatures under keys the policy refuses at admission need a key the attacker
  cannot place in a roster. The corpus suites cover them.

## 2. Result (Measured; `suite.out`, `table.tsv`, `environment.txt`)

16 tests, OK. This was run on Python 3.13.18 with both arms measured; the ssl module reports
OpenSSL 3.5.9.

- **Positive controls.** Every path and both arms accept the member's ordinary signature, and the
  boundary accepts it (`OK`).
- **The divergence.** `R_identity` is accepted by both arms on all 8 paths, and the boundary
  rejects it at `R_IDENTITY`.
  - That is 16 divergences in total, all of them the recorded class `torsion_R`
    (`verification/ed25519_strict/divergences.json`).
  - On the three certificate paths, both arms accept a certificate whose quorum needs that vote,
    so its validity differs between a legacy verifier and the strict policy.
- **Agreement.** `R_negzero`, `R_y_plus_p`, `S_plus_L` and `other_member` are rejected by both
  arms on every path with the path's own signature rejection. The boundary rejects them at
  `R_NEGATIVE_ZERO`, `R_Y_OUT_OF_RANGE`, `S_OUT_OF_RANGE` and `EQUATION`.
- **Equation check.** The `R_identity` signature satisfies [S]B = R + [k]A under the
  specification model's arithmetic. It also discloses the signer's secret scalar:
  a = S·k⁻¹ mod L is checked.

## 3. Telling a rejection at the signature from an incidental one (Measured)

The exact rejection text is not enough. The receipt paths return `None`, and the seed path returns
`seed_bad_signature`, for context failures as well.

- **Recording.** All runner paths verify through one function, `ed25519_verify_any` (runner
  795-797, called at 819, 1829 and 2063). The suite records every call of it during a path's run.
- **Attribution.** An outcome counts as decided at the signature only if all three hold:
  - the target (key, bytes, signature) was verified;
  - every other signature on the path was valid;
  - the path accepted exactly when the target verified.
- **Result.** All 96 outcomes (8 paths × 6 cases × 2 arms) are decided at the target.
- **Control: context mutants.** One context break per path, leaving the signature untouched:
  - another domain's roster (proposal, commit, vote intake);
  - the proposer key swapped (proof certificate);
  - the height advanced (lock certificate);
  - an unreadable receipt body (receipts, seed).

  On both arms, the positive control is then rejected on every path, and the attribution names
  another cause every time. On `receipt_p2`, `receipt_p3` and `seed_answers` the rejection carries
  exactly the signature-rejection value, so the text check alone would have passed it.
- **Control: targeted verifier.** A verifier answers a constant for the target only and verifies
  everything else with the runner's own pure-Python code.
  - Answering accept: `S_plus_L` is accepted on every path.
  - Answering reject: the positive control is rejected at the path's own signature rejection.
  - **RED.** This test's first expectation used a reject-all verifier. That failed: the proof
    certificate path rejected at the outer proposer signature (`Invalid proposer Ed25519
    signature`) before it reached the proof's votes. The cause was the test's own design, not the
    runner, and it is why the verifier is now targeted.

## 4. Bypass and boundary mutation controls (Measured; `controls/`)

- **Bypass.** `strict_policy_holds` passes on the boundary's verdicts. Substituted with either
  arm's verdicts, it fails with exactly the 8 `<path>/R_identity: accepted=True` lines.
- **Boundary faults.** `controls/fault_boundary.py` copies `kernel/`, applies planted faults from
  `kernel/mutants/run_strict_faults.py` (marker-line replacement) and builds `woven-strict-diff`
  (`--locked --offline --release`). The suite is then run with `WOVEN_STRICT_DIFF_BIN` naming that
  binary. Binary hashes are in `controls/binaries.sha256`. The unpatched copy's binary is
  byte-identical to the repository's build (`518b28fb…5f54`).

| Fault | Suite | What the boundary did |
|---|---|---|
| none | OK, 16 tests | |
| `r_identity` | FAILED, 8 | `R_identity` is still rejected, but at `EQUATION` instead of `R_IDENTITY`: caught at the reason only |
| `equation` | FAILED, 10 | `other_member` is accepted (`OK`) on all 8 paths: the strict assertion and the divergence check fail |
| `r_identity` + `equation` | FAILED, 24 | `R_identity` and `other_member` are accepted on all 8 paths, and the certificate-consequence test fails |

- **Masking (Measured).** Removing the R-identity clause alone does not change the verdict.
  dalek's `verify_strict` also rejects a small-order R, which matches the runner campaign's
  "equivalent" `R_identity` mutant (`../m3-dec05-runner/README.md` §6). The clause is redundant at
  the verdict on the serial backend of curve25519-dalek 5.0.0. The reason check catches its
  removal; the verdict check does not.

## 5. What this does and does not establish

- **Measured:**
  - The 8 verification entry points above accept the R = identity signature of a Byzantine key
    holder, on both arms.
  - Not driven, but Argued to give the same verdicts because they call the same functions: the
    start-up recovery re-checks (runner 2908, 2945, 3058 and 3068 via `verify_qc_for_roster`,
    and 2933 via `verify_hex` on the node's own key) and the in-protocol calls at 3136, 3200 and
    3223.
  - On the same bytes, the canonical boundary rejects it at `R_IDENTITY`, rejects the other
    strict-policy cases at their reasons, and accepts the positive controls.
  - Every legacy rejection here is decided at the target signature.
- **Argued:**
  - The only strict-only signature a member with an honest key can make is R = identity. Making
    it publicly discloses the member's own secret scalar.
  - Between nodes that all run the legacy verifier, this is not a disagreement: every legacy arm
    accepts it.
  - It becomes one only when strict and legacy verifiers are mixed: a certificate valid to a
    legacy node is invalid to a strict node. That is a migration hazard for M3 integration.
- **Open:**
  - No first-party consumer of the strict boundary exists yet. A node that verifies through it,
    and a mixed-verifier network, are not tested.
  - The node loop's network intake is called through its functions, not over sockets.
  - Hosted CI has not run this suite; nothing here is an independent operator's run.
- The pinned runner is unmodified. Production remains NO-GO.

## 6. Files and reproduction

- `suite.out`: the suite with `-W error::ResourceWarning`, the kit's flags.
- `table.tsv`: `--table` output.
- `environment.txt`.
- `controls/`: the fault builder, the four control runs and the binary hashes.

To reproduce, from a temp directory:

```
python3 -I <repo>/verification/test_ed25519_strict_protocol.py [--table]
python3 -I <repo>/docs/research/probes/m3-protocol/controls/fault_boundary.py <repo> <workdir> r_identity+equation
WOVEN_STRICT_DIFF_BIN=<printed path> python3 -I <repo>/verification/test_ed25519_strict_protocol.py
```
