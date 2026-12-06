# M3 Policy-Dispatch Contract v1: certified roster, trusted genesis, epoch change, configuration certificates (2026-12-06)

Owner rulings of 2026-12-06, decisions 1 to 3. The code is `verification/ed25519_strict/certified.py`
and the tests are `verification/test_ed25519_strict_certified.py`, 38 tests. `suite.out` is the
output of a kit-conditions run: `python3 -I -W error::ResourceWarning`, from a temp dir.

Labels: **Measured** (a named test), **Modeled** (no consumer in the runner), **fixture**.

## What is implemented

| Ruling item | Where | Tests |
|---|---|---|
| Policy IDs WOVEN-ED25519-LEGACY-0 (rank 0) and WOVEN-ED25519-STRICT-1 (rank 1). Missing, unknown or conflicting policies are refused; no empty, null or defaulted field | `parse_policy`, `CertifiedRoster.validate`, `from_body` | `RosterFormat` |
| v1 certified roster: domain, epoch, members (id, role, key), both quorums, sig_policy, under a domain-separated digest. The runner `Roster` projection is exact | `CertifiedRoster` | `RosterFormat` |
| Genesis from a trusted bootstrap (digest and policy pinned, no self-selection). STRICT-1 by default with strict admission of every key. LEGACY-0 only for the pinned pre-M3 genesis or a `woven-test.` domain with `allow_legacy_genesis` | `TrustedBootstrap`, `admit_genesis`, `PRE_M3_GENESIS` | `Genesis` |
| Epoch change: certificate verified under prev_roster.sig_policy with the predecessor's product quorum; predecessor and successor bound by digest; monotone rank (STRICT to LEGACY refused); a strict successor needs strict key admission; purpose domain-separated | `EpochChange`, `EpochChangeCertificate`, `CertifiedChain.apply` | `EpochChanges` |
| Pinned P5 wire bytes and runner Roster unchanged: the chain is a sidecar over `pinned_rosters[msg.epoch]` | `CertifiedChain.from_sidecar` | used by `test_ed25519_strict_policy_node.py` |
| WitnessClusterManifest per (validator_id, generation) and SeedServiceConfig per (witness_id, generation), signed by a pinned authority under STRICT-1, pinned by digest; exactly four records, uniform policy, strict admission under STRICT-1 | `WitnessClusterManifest`, `SeedServiceConfig`, `sign_config`, `verify_config` | `ConfigCertificates` |
| Every guard is observable: each planted fault in `CHAIN_FAULTS` accepts the scenario its guard refuses | `CertifiedChain(fault=...)` | `PlantedFaults` |
| Light client over certified commit certificates | `verify_commit_certificate` | `LightClientModeled` (**Modeled**: no consumer in the runner) |

The research configuration authority, `RESEARCH_CONFIG_AUTHORITY_SEED`, is a **fixture labelled NOT
A TRUST ROOT**. The epoch-change signatures in the harness come from the runner keyring's seeds
(**fixture**).

## Not shown

- **Live cutover:** none (M3-CUT-08 HOLD); G2 stays OPEN.
- **Production authority:** who the production configuration authority is (M3-AUTH beyond
  research) is not decided.
- **Routing:** how the runner's verification paths are routed by this material is
  `../m3-int-04/`; witness and seed context distinguishability is `../m3-int-06/`.
