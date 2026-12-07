# Final M3 integration ruling of 2026-12-06: record and status

The owner's final M3 ruling of 2026-12-06 came as two pasted documents. Where they differ, the
stricter one applies. They accept c6370bd to b5314e8 (INT-01, 02, 04, 06, 07, 08, c149, c150),
with 8 of 9 review criteria met and hosted CI acknowledged as BILLING_BLOCKED. This file records
the rulings as applied and where each one stands. It is a summary written by the controller, not
the owner's text.

Standing locks, unchanged:
- RESEARCH_GO / ENGINEERING_GO / PRODUCTION_NO_GO.
- Receipt-2 FROZEN; O1-32C NOT AUTHORIZED.
- O5.1 HOLD, L1 runtime HOLD, M3-CUT-08 HOLD.
- MS-T07 PARTIAL/OPEN; L1-C1 and general authority expansion FROZEN.
- S1 unmechanized.

Labels: **Measured**, **Argued**, **Open**, **Held**.

## 1. Rulings as applied

1. **curve25519-dalek 5.1.0.** The named deviations (new API, serial-backend refactors) are
   accepted in principle, and the fix-only restriction is removed. The dependency-age gate stays,
   with no bypass. `=5.1.0` may be adopted only after 2026-12-13T06:38Z, with zero new advisories,
   and only once these are confirmed:
   - the reviewed registry artefact and its package checksum;
   - a complete reviewed diff inventory;
   - exact campaign parity, including mismatch and panic identities;
   - all 12 compiled structured mutations under 5.1.0, shown on their own, not inferred from the
     14 exact campaigns;
   - the actual resolved feature graph and the full workspace offline closure;
   - a current advisory review and an explicitly qualified backend configuration.

   Prohibited: unrelated dependency upgrades, removal of strict admission guards, unexplained
   semantic changes.
2. **Option (i), an immutable key-policy binding.**
   - Bind(K, P1) ∧ Bind(K, P2) ⇒ P1 = P2, on the public-key bytes or a canonical fingerprint.
   - It survives cache replacement, configuration rollback, backup restoration and recovery.
   - Refused: re-pinning in either direction, reuse of retired credentials, and an unknown or
     ambiguous binding.
   - A policy change migrates to new keys at a new generation.
   - The binding alone does not establish replay safety. Where the existing signed context cannot
     distinguish operations, generations and domains without changing signed bytes, the refusal is
     kept and the incompatibility goes to a separate ruling.
   - No new receipt format, and no live key migration.
3. **The configuration authority.** An independently administered, threshold-controlled authority
   (proposed 3 of 5, HSM custody, disjoint from consensus, witness and seed hosts) is approved as a
   design direction only. Two 3-member quorums may share a single custodian, so non-equivocation
   and continuity, or a higher threshold, are needed. It is documented, not implemented.
4. **Canonical-signing readiness before STRICT-1 activation.** All 4 of 4 witnesses must show:
   - strict key admission;
   - valid canonical signatures over actual protocol messages;
   - strict verification of protocol-2 receipts and applicable RPC responses;
   - correct authenticated policy and configuration binding;
   - persistence of the configured policy across restart and recovery;
   - rejection of stale configurations, wrong policies and unauthorized fallback.

   Challenges are fresh and context-bound, with positive controls. The operational quorum stays
   3 of 4. This authorizes no cutover.

- **Qualification A.** Name the predicate behind the 6,224 control violations precisely, and do not
  call them forks.
- **Qualification B.** Classify the policy node as "Executable research integration demonstrated;
  canonical adoption pending."

The order: (1) the binding, (2) readiness, (3) 5.1.0 qualification, (4) hosted CI (an external owner
action), (5) freeze and review the candidate.

## 2. Status

| Item | Status | Evidence |
|---|---|---|
| Ruling 2: key-policy binding | **Done** (research). A signed, hash-chained key-policy registry; a canonical fingerprint over [8]A; start-up admission against the pinned head and a high-water mark. 30 tests; 27 planted mutations, one for every refusal code, each disabling its code at every site that raises it, with one case per site, each detected (after the contract reviews of a56afe2 and 6d41547). The policy node's registry admission has its own mutation (skip_registry_admission). The policy node (sidecar v2) refuses to start without it, and its 36 tests pass with it (`policy_node_suite.out`) | `../probes/m3-key-policy/README.md` |
| Ruling 2: replay | **Argued; submitted for a separate ruling.** Within the authorized scope the signed bytes suffice. Two cases do not. A protocol-2 receipt names no generation: this is **refused** in code (AMBIGUOUS_GENERATION). A registration receipt's digest names no domain, so one key reused across deployments would be accepted in both: this is **not refused** in code, and it is excluded only by an unenforced configuration rule (one deployment per witness key). No signed byte was changed | `../probes/m3-key-policy/README.md` §3 and §4 |
| Ruling 2: backup restoration of the trusted configuration together with the high-water file | **Open**: Assumption A (rollback-resistant storage) | `../probes/m3-key-policy/README.md` §2 |
| Ruling 3: authority | **Documented** as a design direction; non-equivocation **Open**. At 3 of 5, one Byzantine custodian can fork the registry; fork-freedom needs per-custodian non-equivocation *and* 2t − n ≥ f + 1 (corrected after the contract review of a56afe2) | `authority-design-2026-12-06.md` |
| Ruling 4: readiness | **Done** (research). 4 of 4 witnesses, 8 fresh challenges each, over real ADVANCE (protocol 2) and QUERY (protocol 3) messages, judged at the strict boundary. Honest: ready, 32 of 32. One R = identity witness: not ready (0 of 8, R_IDENTITY). Once admitted, the manifest's STRICT-1 binding is recovered from the signed registry and high-water file alone after a restart, with rollback refused. 13 tests, 7 planted mutations. No manifest was activated | `../probes/m3-readiness/README.md` |
| Ruling 1: 5.1.0 qualification | **Every condition met as of 2026-12-06 except the age gate** (Measured): checksum `94c1aa5a…516f` from six sources, not yanked; 30 of 30 diff files classified; parity of rows and of failure identities (exit status, failing tests, panic sites) in all 27 build campaigns; the 12 structured mutations, each shown compiling and resolving 5.1.0; workspace feature tree identical but for the version string; full workspace build, clippy and tests from vendored sources offline; advisories clean on the db of 2026-12-05; serial backend only. The diff review is the controller's (Argued) | `../probes/m3-qual-510/README.md` |
| Ruling 1: the pin | **Held** until the age gate clears at 2026-12-13T06:38Z and the advisory review is repeated then. `kernel/` is unchanged | `../probes/m3-qual-510/README.md` |
| Hosted CI | **Blocked, not passed** (account billing refusal). Restoring it is an owner action; when it runs, rerun the workflows on the commit recording these rulings | `decisions-2026-12-06.md` §2 |
| Registration domain (owner, 2026-12-07; M3-AUTH-DOMAIN) | **Done within one registry** (research). Ruling 2's item 2 is now refused where the deployments share one registry (one hash chain under every node's pin): Bind(K, D1, P1) and Bind(K, D2, P2) imply D1 = D2 and P1 = P2 (DOMAIN_REBIND), controls DOM-01 to DOM-09. Registry suite: 42 tests, 28 mutations. **Not** refused across registries, even two chains signed by one authority (DOM-09): residual M3-RES-REG-DOMAIN, closed only by the M4 domain-bound preimages. This changes the implementation after d5c6520, so the 50 of 50 kit below is not evidence for it | `domain-ruling-2026-12-07.md` |
| Candidate kit | **Measured.** Full mode on d5c6520 from a clean clone (tree clean before and after): PASS 50, FAIL 0, SKIPPED 0, REPRODUCED; 20 of 20 checksums match; SHA256SUMS verified. 2964fcc changes only the key-policy README over d5c6520. Hosted CI on 2964fcc: 9 jobs not started (billing), 0 steps | `../probes/verify-kit/full-run-d5c6520.out` |

## 3. The strict boundary's name

One ruling text says the readiness checks are verified through
`woven_kernel::strict::strict_verify`. No function by that name exists. The production path is
`woven-strict-diff --production`, which runs `strict::admit_public_key` and then
`conformance::verify_admitted_bytes`. The readiness gate and the policy node both use it
(`../probes/m3-readiness/README.md` §2).

## 4. Qualification A: what the 6,224 control violations are

The figure comes from the `mutant_consensus_legacy` cluster of the policy-node suite
(`../probes/m3-int-04/README.md` §2): strict_genesis with every honest node running the planted
`consensus_legacy` bypass, which sends consensus signatures to the LEGACY-0 verifier.

The audit is `invariant_violations` in `verification/test_ed25519_strict_policy_node.py`. It checks,
on every input that an **honest** node's gate **accepted**:

    Accept(x) ⇒ AuthorizedContext(x)
    Accept(x) ∧ P(C_x) = STRICT-1 ⇒ PolicyUsed(x) = STRICT-1 ∧ StrictVerify(x)

C_x is re-derived by the audit from the input and the certified material: the roster of the epoch
the signed body names, the witness manifest, or the seed config. StrictVerify is the Python
reference model.

6,224 is the number of findings the audit printed in that run. Each finding is one accepted gate
call of one honest node that breaks one clause. In this control every finding is of one of two
kinds (asserted by `test_the_invariant_audit_detects_the_consensus_bypass`):
- "certified context is WOVEN-ED25519-STRICT-1": the call was judged under LEGACY-0 although its
  certified context is STRICT-1;
- "StrictVerify rejects": the accepted input fails the strict reference, for example a vote signed
  with R = identity.

One call can produce both findings. The count depends on timing and is not asserted.

**They are not forks.** The same run has no conflicting height: no two validators committed
different (epoch, value) pairs at any height (`conflicts []`, `../probes/m3-int-04/suite.out`).
They are policy-routing violations: accepted signatures that STRICT-1 forbids.

## 5. Qualification B: the policy node

**Executable research integration demonstrated; canonical adoption pending.**

The policy node wraps the unedited pinned runner, as a sidecar process per node. It is not part of
the runner, the kernel or any canonical deployment, and nothing activates it.
