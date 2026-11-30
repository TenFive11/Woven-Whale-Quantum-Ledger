# Owner-supplied research package, version 2 (2026-11-30)

The `original/` directory holds the package byte for byte. Nothing in it is edited; any later change
to these texts is made elsewhere as a reviewable diff.

## Provenance

| Item | Value |
| --- | --- |
| Upload | `woven-four-research-deliverables_2.zip`, supplied by the owner on 2026-11-30 |
| ZIP sha256 | `6f0bfb811f9c852c5291cdc42387482ef649f285dd35b95fefd9ec212b855cc5` (matches the owner's stated value) |
| Internal manifest | `original/SHA256SUMS` covers the four documents, and `sha256sum -c` reports OK for each; `README.md` is not covered |
| Stated base | archive `a616149786acd5688d49fa24b1a2dd75c2f7b79b` and the merge `5a5e89c` |
| Author | not named in any document |

| File | sha256 |
| --- | --- |
| `01_S1_fixed_roster_proof.md` | `3ed5c144e6d6cfc24c1d6b00d162898cb3e81661a1e3ba1889c98f0abca26997` |
| `02_Assumption_A_OD_decisions.md` | `f42e8cb01c336ff4da8809b03102e5e2aa3da019e43bcb60e4b9f19e8e20724e` |
| `03_M3_normative_crypto_policy.md` | `b19db53bdfe7a757850a94a50a28a66b4ed480e68f658cae73c5da05acbc2061` |
| `04_L1_late_lock_correction.md` | `0e21f58e697a64e6ce04f730c12d3246552ca49ebfb7823c28391a80011d4f8d` |
| `README.md` | `557294147e2228b7df209a1e397d37af0f2fbda02d1cdb7e336151a61a09039b` |

**A version 1 exists and is not in the repository.** Earlier the owner reported different file
names and hashes: `S1_unbounded_round_safety.md` `4fb939f1…cb096`, `Assumption_A_fourteen_decisions.md`
`42982306…190d2e`, `M3_normative_ed25519_policy.md` `1c6f0ce7…df9776`, `L1_late_lock_correction.md`
`5f2b2522…1dde67` and `README.md` `12d92680…f1c637`. Neither version is canonical until the owner
reconciles them. The repository's own research artifacts are not overwritten by this package.

## Checks against the repository (2026-11-30)

- **Matches.** The sha256 values that `01_S1` names for `WovenP2_Core.tla` (`59b47c27…`),
  `WovenP2_Unask.tla` (`dc4c2003…`) and `WovenP2_UnaskCrash.tla` (`0dd4d03b…`) match those files at
  `a616149` and at `main` (`5a5e89c`). `03_M3` names the pinned runner sha256 `7fa457b6…`, which matches.
  The cited files `docs/superpowers/specs/2026-11-26-o5-witness-anchor-design.md` and
  `docs/research/rule-of-five-and-unasking.md` exist. The invariants named in `01_S1`
  (`Inv_PrevoteRespectsPriorPrecommit`, `Inv_QuorumBarrier`, `Inv_Agreement`) and `CERT_MODE` and
  `MuVotable` exist in `WovenP2_Core.tla` and `WovenP2_Unask.tla`.
- **Two different lists called OD-1 to OD-14.** The package's `02_Assumption_A` OD-1 to OD-14 are
  proposed requirements. The repository's OD-1 to OD-14 in
  `docs/research/anchoring/assumption-a-requirements.md` are open owner questions. The package says
  so itself: "fourteen new proposed decisions, not the unavailable original OD text".
- **The anchor tuple differs.** `02_Assumption_A` defines a seven-field anchor
  `A=(w,g,c,origin,seed_required,quiet_done,M)` with a compare-and-advance over `(g,c,root)`. The
  owner's ruling states `A=(g,c,R)`.
- **A superseded version pin.** `03_M3` recommends the locked `curve25519-dalek 5.0.0`, which
  RUSTSEC-2026-0620 now affects. The owner's SEC-EX-2026-001 supersedes that recommendation.
- **The fault bound differs between documents.** `04_L1`'s conditional theorem assumes at most f
  Byzantine validators on each axis (a conjunctive bound), but it cites S1's same-round uniqueness,
  which is stated under a disjunctive bound. The stronger hypothesis implies the weaker one, so the
  citation is sound, but the two documents state different fault models.

Claims from these documents are recorded in `docs/research/claims.jsonl` under source
`owner:research-package-v2-2026-11-30` as they are checked.
