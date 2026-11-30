# Assumption A — Proposed OD-1 through OD-14 decision register

**Status:** fourteen new proposed decisions, not the unavailable original OD text. No deployment qualification. Baseline: archived `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md` and `woven-maths-current.md` §§5.10–5.11; later DG-Q/quarantine rulings supplied in conversation.

## Formal contract

For witness identity w, active generation g, monotonic counter c and authenticated map M, anchor A=(w,g,c,origin,seed_required,quiet_done,M). Map entry for key k is (c_k,h,seq,sd), where sd is a domain-separated SHA-256 digest of the whole canonical state (key,h,seq,mr,lr,lv,digest). If compressed to a root, authenticated membership AND nonmembership proofs are required; generation, counter and map root must be one authenticated state commitment. The root must bind the complete map, not just the most recently touched key. Counter and sequence may never regress; an equal sequence must be exact replay. Use the archived §5.2 transition rules, including independently nondecreasing sequence; lexicographic height alone is insufficient.

Within a continuing generation, an honest witness acknowledging state v may only subsequently authorize v or a protocol-permitted successor. It may refuse/silence if the anchor or proof is unavailable. No authoritative absence or old value may be returned just because SQLite lost a row. For each acknowledged state, require an authenticated anchor transition that was durably finalized before authorization. After an ambiguous update, do not sign until reconciled under the trusted authority; DG-Q applies. A generation change is a separate certified transition, not permission to reset history.

### Conditional lemma (same generation)

Induct over authoritative anchor transitions. Base: enrollment sets the certified initial map. Write: validate against current trusted map, durably advance authenticated anchor, then authorize receipt. Replay: compare complete tuple digest, not merely sequence, and retain map. Cache wipe/restore: cannot affect A; answers/decisions use verified A or refuse. Fault of anchor authority: fail closed or classify witness as faulty. Thus the acknowledged lower bound persists in a continuing honest generation, assuming nonrollback, correct authenticated binding and enforcement. This does not prove cross-generation safety, concurrent starts, hardware correctness or availability.

## Decisions

| ID | Proposed ruling | Acceptance evidence / unresolved qualification |
|---|---|---|
| OD-1 | Adopt a per-witness independent trusted anchor; prefer a physical TPM 2.0 NV prototype or a stateful HSM service after capability comparison. | Device model, firmware, attestation, reset/restore privileges, failure semantics and cost recorded. A signing-only cloud KMS is not sufficient by itself. |
| OD-2 | Bind witness identity, generation, counter, origin, seed-required and quiet-done flags and complete per-key map/root. | Substitution of every field, stale root, missing key and tampered membership/nonmembership evidence rejected. |
| OD-3 | No separate unbound counter and digest writes treated as atomic. Require a recoverable authenticated transition protocol with a single authoritative commit point. | Crash cut before/after every device command, uncertain success, concurrent transitions; no same-counter alternative state. Counter advancement without recoverable matching root yields fail-closed, not a guessed mapping. |
| OD-4 | Provision monotonic, non-rollback NV policy; forbid rollbackable vTPM/snapshot as trust anchor unless independently proved. | Verify actual TPM index attributes, deletion/clear authorization, power-loss semantics, non-orderly persistence strategy. Test reset, index deletion/recreation, host/VM restore and exhausted counter. |
| OD-5 | Separate device administration, recovery authority, signing credentials and application operator. | Signed deployed principal graph, explicit deny tests including reset/undefine, export, reconfiguration and policy escalation. |
| OD-6 | Signing authority must not be usable outside the checked anchor/evidence gate. | Direct sign bypass, stolen application credential, concurrent signer copies, rollback of executable/config. If host can sign independently, classify compromise as Byzantine and do not claim host-compromise protection. |
| OD-7 | Cache and intent are untrusted; anchor before receipt, exact replay only. | Crash matrix intent→anchor→row→cleanup→sign; cache tamper/restore/wipe, lost plaintext, anchored-only receipt and stale registration negative controls. |
| OD-8 | Device failure, missing anchor, uncertain update or binding mismatch fails closed; apply DG-Q to restart. | Local marker failure, supervisor restart, power interruption, external authorization denial, operator recovery proof; no automatic restart authorization. |
| OD-9 | Loss of anchor triggers certified generation increase, new signing key, retirement of old key and updated pins. No silent reset. | Old/new coexistence, stale configuration and rollback of roster; old key cannot authorize a new receipt under current roster. Transition cannot admit mixed generation evidence. |
| OD-10 | Preserve all-other-witness exact-state seeding: all three others, fresh single-use nonce, pinned current generations/keys, exact tuple/digest. | Two-of-three negative control, stale challenge, substitution, replay, silent/lying peer and missing plaintext. Seeding refusal is an accepted availability cost. |
| OD-11 | Preserve change 37's shared deadline and quiet period; clock assumptions explicitly qualified. | W(1+ρ)<Q(1−ρ), measured rate error, suspend and hypervisor pause behavior; anchored mode refuses unqualified clocks. Preserve decision-window bound. O5.1 remains held. |
| OD-12 | One effective faulty witness in the relevant fence history; document shared failure-domain constraint. | Independent power/storage/admin/custody/update roots and recovery principals; model joint failure. Two anchor losses require out-of-band decision, not automatic reseeding. |
| OD-13 | Measure hardware capacity, latency, wear, failure modes; no batching that acknowledges before trusted commit. | Per-write and tail latency, sustained and burst rate, endurance estimates based on vendor/device data, power cuts, throttling, exhaustion, fail-closed behavior. |
| OD-14 | Require independent deployment qualification and evidence before declaring A satisfied. | Signed device/policy readback, custody and principal graph, all adversarial probes, independent operator and auditor attestations, immutable logs and reproducible release. Keep hardware proof boundary explicit. |

## Concrete anchor transition requirement

The hardware adapter must implement an abstract compare-and-advance operation for `(g,c,root)` with an expected previous state and a new state; it returns success only when the new authenticated state is durable. A plain TPM NV counter provides only a portion of that abstraction. If using multiple NV objects, design a crash-recoverable binding protocol or accept fail-closed loss of service on ambiguous cuts; do not claim a TPM command atomically updates separate objects without evidence. Two independent devices accepting the same identity/generation is forbidden. A snapshot of the device itself must not be a valid restore mechanism.

TPM specification distinguishes counters, ordinary NV and orderly behavior, and exposes authorized deletion/reset operations. Device policy and physical qualification matter: https://trustedcomputinggroup.org/wp-content/uploads/TPM-2.0-1.83-Part-1-Architecture.pdf ; https://github.com/tpm2-software/tpm2-tools/blob/master/man/tpm2_nvundefine.1.md . No device has been selected or tested here.

## Clock mathematics

If each clock rate is in [1−ρ,1+ρ], the maximum real window is W/(1−ρ), minimum real quiet Q/(1+ρ). Require strict inequality, equivalent to W(1+ρ)<Q(1−ρ). For W=4, Q=5, ρ=.001 the margin is 5/1.001−4/.999≈0.991001 s. A frozen or discontinuous clock is outside this argument. Do not assume this bound alone proves every cross-generation history.

**Decision:** approve as a candidate hardware design contract; no hardware provisioning or production acceptance. Original OD identifiers need reconciliation when their actual statements become available.
