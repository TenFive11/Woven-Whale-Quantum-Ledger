# Woven Ledger research deliverables — 2026-11-30

Four independently developed specifications based on the supplied a616149 archive and user-reported subsequent merge at 5a5e89c. The later S1 proof, OD-1–OD-14 source register and L1 candidate were not supplied; this package is not an approval or reproduction of those unavailable artifacts. No changes to the repository, no new executable/TLC/TLAPS runs, no hardware qualification, and no production authorization.

1. 01_S1_fixed_roster_proof.md — written unbounded-round proof for the archived abstract core and stated Mu variants.
2. 02_Assumption_A_OD_decisions.md — fourteen proposed hardware and operational decisions with acceptance evidence.
3. 03_M3_normative_crypto_policy.md — strict Ed25519 normative specification, compatibility and testing requirements.
4. 04_L1_late_lock_correction.md — proposed scheduler/dissemination correction, conditional good-round theorem and remaining synchronizer obligation.

Check document digests with `sha256sum -c SHA256SUMS`. The user confirmed the merge, not independent CI closure. Production NO-GO; O5.1 HOLD. The written S1 argument is submitted for independent review and mechanical checking, not a proof of implementation or arbitrary epoch transitions.
