# Gate A acceptance and the witness-key granularity ruling (owner, 2026-12-07)

The owner's second review of 2026-12-07 came as two pasted documents. Where they differ, the
stricter one applies, as for every earlier ruling. This file records the rulings as applied. It is a
summary written by the controller, not the owner's text. The first ruling of the day is
`domain-ruling-2026-12-07.md`.

Labels: **Measured** (a named test or run), **Argued** (read from source), **Open**, **Held**.

## 1. Gate A: accepted within one registry

Both documents accept Gate A (M3-AUTH-DOMAIN) through 7eb4026, with claim c161, the additions-only
state correction and the hard-coded-domain negative control, under RESEARCH_GO / ENGINEERING_GO /
PRODUCTION_NO_GO. The accepted guarantee is per accepted registry history R:

    Bind_R(K, D1, P1) and Bind_R(K, D2, P2)  =>  D1 = D2 and P1 = P2

It is not claimed across separate registry histories, even two signed by one authority. DOM-09 is a
limitation reproduced, not a failed control. Two separate guarantees could close the gap, and
neither is claimed from the current registry:
- domain-bound receipts (M4) address cross-deployment receipt replay;
- a globally consistent, non-equivocating registration authority could enforce key uniqueness.

No further authority implementation is authorized in M3. Gate A is frozen at its reviewed
implementation (7eb4026).

Evidence as accepted (reported by the controller, reviewed APPROVE by the contract reviewer; the
owner did not rerun it, because the repository was not reachable from the owner's side):
registry suite 42 of 42, policy-node suite 36 of 36, readiness suite 13 of 13, `npm run check`
125 of 125. The 50-step full kit stays attributed to d5c6520. It is not extended to 7eb4026.

## 2. Witness-key granularity (answers `domain-ruling-2026-12-07.md` section 6, question 1)

The two documents differ:

| | Document 1 | Document 2 |
|---|---|---|
| Key scope | (deployment, witness_id, generation, sig_policy) | (D, W, V, G, P): deployment, witness id, validator, generation, policy |
| P5 shared witness seed | valid | retained as a historical research fixture only |
| Per-validator keys | not required | **required** for production |

Document 2 is the stricter, so it applies. Document 1's argument was checked and holds as far as it
goes (**Argued**, read from source; no test checks it, and none is added while Gate A is frozen):
every witness receipt signs the witness id and the validator's key
id, `"w"` and `"k"`, in protocol 2 and protocol 3 (`verification/run_p5_multiheight_testnet.py`
lines 1754 and 1764). A receipt for one validator therefore does not verify as another's (claim
c162). Document 2 keeps the per-validator rule for a different reason, which that argument does not
answer: a shared key widens what one credential authorizes, and per-validator keys give narrower
authorization, more precise revocation and clearer attribution. Neither document claims that
per-validator keys make independent failure domains. Keys held on one host under one administrator
can be compromised together.

### The rule

A witness signing key is provisioned for one immutable authorization context

    C_K = (D, W, V, G, P)

and the same signing key is never reused across differing contexts. A key may sign any number of
authorized operations within its context. The rule does not ask for a new key per operation, round
or height.

Example inventory: 8 validators with 4 witnesses each need 32 logical key assignments per
generation, with a 3 of 4 threshold per validator. That is 32 keys, not 32 independent physical
services.

### Disposition

| Item | Ruling |
|---|---|
| The existing shared-seed P5 fixture | RETAIN, unchanged |
| Historical P5 evidence | ACCEPTED within its original scope |
| The shared-seed fixture as evidence of key isolation | NOT ACCEPTED |
| A new production deployment with shared witness keys | NOT AUTHORIZED |
| Per-validator witness-key separation | REQUIRED (production provisioning acceptance) |
| Runtime key migration | HOLD |
| Editing the pinned runner | NOT AUTHORIZED |

What enforces it: nothing in M3 code. The registry enforces the (D, P) part within one registry
(DOMAIN_REBIND, REPIN). The W, V and G parts are a provisioning acceptance requirement for the
eventual production candidate, and the registry still allows one key to serve several subjects
under one policy, as the P5 fixture needs. Making it a registry rule would refuse that fixture, and
the owner retained the fixture, so no code was changed.

## 3. Gate B: is the hold arbitrary?

The user asked whether Gate B is arbitrary and, if it is, to release it. It is not, and it stays
held. Both documents also keep it.
- The rule is the project's standing dependency rule ("Pin dependencies to exact versions that are
  at least two weeks old", `CLAUDE.md`), enforced by `kernel/check_lock_age.py` (14 days from the
  crates.io `created_at`). curve25519-dalek 5.1.0 was created 2026-11-29T06:38:12Z, so the gate
  clears at 2026-12-13T06:38:12Z (01:38:12 EST).
- What the wait buys: time for a yank, a new advisory or a report of a compromised release to
  appear against the new version itself. The six-source checksum, the diff review and the campaign
  parity do not cover that.
- What it costs: little. The advisory it fixes (RUSTSEC-2026-0620, the AVX-512 backend) is
  mitigated now by the forced serial backend, with a negative control.
- The 2026-11-30 waiver of the age rule for this fix was withdrawn by the ruling of 2026-12-06
  ("the dependency-age gate stays, with no bypass"), and both documents of this review repeat the
  hold. Releasing it would bypass a build check the standing instructions forbid weakening.

After it clears: repeat the advisory review, land `=5.1.0`, `Cargo.lock` and
`kernel/expected_features.txt`, and qualify the configuration actually adopted. The 12 structured
mutations under 5.1.0 are already recorded (`../probes/m3-qual-510/README.md` section 2.4).
Then run one full kit, from a clean copy, on a candidate that contains both Gate A and 5.1.0.

**Outcome (2026-12-13, added).** The gate cleared at 06:38:12Z and Gate B ran from 06:45Z. On
`a3dabda`: the lock-age check passes for all 53 registry packages; the advisory review against a
freshly fetched advisory-db (`9af89d8`) is clean, and no advisory added since `7720381` names a
crate in the lock; crates.io gives the recorded checksum, not yanked; `features_match_record`
failed first on the 2 version lines and passes after regeneration; the backend is serial; and the
full kit from a clean clone is PASS 50, FAIL 0, SKIPPED 0, REPRODUCED. Hosted CI: 9 jobs not
started (billing), so Gate C stays BILLING_BLOCKED. Record:
`../probes/m3-qual-510/adoption/README.md`.

## 4. Gate C and the closure register

Gate C stays BILLING_BLOCKED, NOT EXECUTED. Hosted CI on 7eb4026: 9 jobs not started (the billing
refusal), 0 steps. Restoring billing is the account owner's action. Hosted qualification must run
on the final post-dependency candidate.

| Item | Status |
|---|---|
| Gate A (registration domain) | ACCEPTED, scoped to one registry; frozen at 7eb4026 |
| Witness-key granularity | RESOLVED (section 2) |
| Cross-registry replay exclusion (M3-RES-REG-DOMAIN) | OPEN (residual) |
| Gate B (5.1.0) | HELD until 2026-12-13T06:38:12Z |
| Gate C (hosted CI) | BILLING_BLOCKED |
| Final cumulative kit and review | PENDING (after Gate B) |
| M3 engineering closure | OPEN, the sole promotion priority |

No new implementation tranche is opened while Gates B and C wait. No new general authority
architecture, receipt protocol or synchronizer work is authorized.

## 5. Standing locks

- Receipt-2 FROZEN.
- O1-32C NOT AUTHORIZED.
- M3-CUT-08 HOLD; O5.1 HOLD; L1 runtime HOLD.
- MS-T07 PARTIAL / OPEN.
- General authority and L1 expansion FROZEN.
- Production NO-GO.
