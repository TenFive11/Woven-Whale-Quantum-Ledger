# M3 integration decisions of 2026-12-06 (second ruling): record and status

The owner's second ruling of 2026-12-06 was pasted in the session. It answers the open decisions of
`ruling-2026-12-06.md` §7 and accepts 167e5cd to ab84310 under RESEARCH_GO / ENGINEERING_GO /
PRODUCTION_NO_GO. This file records the decisions as applied, and where each one stands. It is a
summary written by the controller, not the owner's text.

Labels: **Measured**, **Argued**, **Open**, **Held**.

## 1. Decisions as applied

1. **Policies and genesis.**
   - The identifiers are WOVEN-ED25519-LEGACY-0 (rank 0) and WOVEN-ED25519-STRICT-1 (rank 1).
   - No policy field is empty, null or defaulted.
   - A new genesis is STRICT-1, with strict admission of every genesis key.
   - LEGACY-0 is allowed at genesis only for a pinned historical pre-M3 genesis, or for a test
     harness with `allow_legacy_genesis`.
   - A missing, unknown or conflicting policy is refused, and so is STRICT to LEGACY.
   - Genesis comes from a trusted bootstrap configuration, never from self-selection.
2. **Certified roster v1 and epoch change.**
   - cert_qc is verified under the predecessor roster's policy.
   - Transitions are monotone, and a strict successor needs strict key admission.
   - The P5 wire bytes and the runner's Roster are unchanged: the certified material is a sidecar
     over `pinned_rosters[msg.epoch]`.
   - G2 stays OPEN. No live cutover; M3-CUT-08 HOLD.
3. **M3-AUTH.**
   - The frozen witness and seed formats are kept, and `sig_policy` is named in the pinned
     records.
   - Each process has an immutable WitnessClusterManifest per (validator_id, generation), pinned
     by digest.
   - All four endpoints have one policy, and a mixed cluster is refused at startup. Strict key
     admission applies under STRICT-1.
   - A mid-process mismatch is a fail-closed quarantine, and no peer can override the policy.
   - If unchanged signed bytes cannot tell contexts apart, the incompatibility is documented and
     the wire protocol is left unchanged.
   - The research fixture is not a trust root.
4. **M3-INT-04, option (b).**
   - `policy_node` is a research wrapper over the unedited pinned runner, with no permissive
     fallback.
   - Every protected boundary has an executable bypass mutation.
   - Accept(x) ∧ P(C_x)=STRICT ⇒ StrictVerify(x), and Accept(x) ⇒ AuthorizedContext(x).
5. **The 5.1.0 adoption** is conditional on three things: provenance, a complete diff audit showing
   fix-only hunks, and M3-INT-02.
   - Only then: the =5.1.0 pin, Cargo.lock, and a version-string-only expected_features.txt.
   - The 5.0.0 runner configuration is kept, with a separate 5.1.0 profile.

**Execution order:** INT-01/07; INT-02; INT-04/06; INT-08/09/10.

**Standing locks:**
- PRODUCTION_NO_GO.
- Receipt-2 FROZEN.
- O1-32C NOT AUTHORIZED.
- O5.1 HOLD, L1 runtime HOLD, M3-CUT-08 HOLD.
- MS-T07 PARTIAL/OPEN.
- L1-C1 and authority FROZEN.

## 2. Status

| Item | Status | Evidence |
|---|---|---|
| INT-01/07: provenance and diff audit | **Done; the strict condition is not met as written.** One fix hunk, in AVX-512 code this profile does not compile, plus new API and serial-backend refactors. Every deviation is named; Argued semantics-preserving and Measured consistent | `../probes/m3-int-01/README.md` §4 |
| INT-02: 921/25 on a separate 5.1.0 profile | **Done.** v500 and v510 are identical in every decision, row for row (14 of 14 campaigns, 921 rows each); 4/1/8 and 12/12; with a negative control | `../probes/m3-int-02/README.md` |
| Pin adoption (=5.1.0) | **Held.** The fix-only condition is unmet (owner decision), and `kernel/check_lock_age.py` blocks until 2026-12-13T06:38Z. Changing that check would weaken it, which is not authorized | `../probes/m3-int-01/README.md` §4 |
| Decisions 1 and 2: certified roster v1, genesis, epoch change | **Done** (research): 38 tests, with planted faults | `../probes/m3-certified/README.md` |
| Decision 3 / INT-06: manifests and seed config | **Done** (research). The distinguishability analysis: sufficient within scope; protocol-2 keys across a policy change are **Open** and stopped before any wire change | `../probes/m3-int-06/README.md` |
| Decision 4 / INT-04: policy node | **Done** (research): 36 tests, 7 measured scenarios, 13 bypass mutations; invariant violations 0 (6224 in the control). Strengthened after the contract review (c149) | `../probes/m3-int-04/README.md` |
| Finding: STRICT-1 and witness start-up | **Measured.** An R = identity witness under a STRICT-1 manifest stalls a fresh start, exactly as a stopped witness does with the unwrapped runner (runner changes 23 and 30) | `../probes/m3-int-04/README.md` §3 |
| INT-08/09/10: full kit | **Measured.** Full mode on c6370bd from a clean clone (tree clean before and after): PASS 48, FAIL 0, SKIPPED 0, REPRODUCED; 108 of 108 expected lines found; SHA256SUMS verified | `../probes/verify-kit/full-run-c6370bd.out` |
| INT-08/09/10: hosted CI | **Blocked, not passed.** Every job since f354b63 was refused before start (runner_id 0) with GitHub's billing message ("recent account payments have failed or your spending limit needs to be increased"). Account-level; the owner must resolve it | `.claude/state.json` |

## 3. Owner decisions this leaves open

1. Whether to accept the named 5.1.0 deviations (new API, serial refactors) in place of the strict
   "fix-only" condition. Landing would then wait for the 14-day gate, from 2026-12-13T06:38Z.
2. Protocol-2 receipts across a policy change (`../probes/m3-int-06/README.md` §2). The options
   are:
   - (i) a registry rule: a key is never re-pinned under another policy;
   - (ii) a versioned receipt format. Protocol 4 and 5 are not authorized.
3. The production configuration authority (M3-AUTH beyond research).
4. A migration rule for the start-up finding: every witness key must sign canonically before a
   STRICT-1 manifest is pinned. This is an operational precondition, not a code change.
