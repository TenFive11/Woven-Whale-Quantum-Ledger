# M3 final candidate review and the registration-domain ruling (owner, 2026-12-07)

Two owner documents of 2026-12-07 rule on the candidate recorded in `final-ruling-2026-12-06.md`.
Where they differ, the stricter one applies, as before. This record says how each ruling was applied
and what evidence answers it.

Labels: **Measured** (a named test or run), **Argued** (read from source), **Open**.

## 1. The candidate

**Accepted** by the owner as an engineering candidate through ac9ea0e, within the demonstrated
research and engineering scope: RESEARCH_GO / ENGINEERING_GO / PRODUCTION_NO_GO.

| Commit | Classification | Evidence |
|---|---|---|
| d5c6520 | Tested implementation candidate | full kit, 50 of 50, from a clean clone (`../probes/verify-kit/full-run-d5c6520.out`) |
| 2964fcc | Documentation-only successor | `git diff --stat d5c6520 2964fcc`: the key-policy README only |
| ac9ea0e | Evidence and state-record successor | records only; `npm run check` 125 of 125; contract review APPROVE |

The owner notes that GitHub returned 404 to them for ac9ea0e. They accepted the kit, the diff
classification and the review as supplied evidence, not as results they reproduced.

The 50 of 50 result is evidence for d5c6520 only. Any change to the implementation, including the
registration-domain correction below and the 5.1.0 pin, needs a new kit run and hosted CI on the
new candidate.

## 2. M3-AUTH-DOMAIN: the registration domain

### The ruling

- The unenforced rule "one deployment per witness key" is **not accepted** as a security guarantee.
- A narrow configuration-level correction is authorized. It may not change Receipt-2, protocols 2
  and 3, any signed receipt byte, or `kernel/`.
- The immutable key binding is extended to the domain:

      Bind(K, D1, P1) and Bind(K, D2, P2)  =>  D1 = D2 and P1 = P2

  K is the signing public key, D the authenticated registration (deployment) domain and P the
  authenticated verification policy.
- Qualification: a deployment-local registry cannot establish global uniqueness. Cross-deployment
  exclusion needs either a common configuration-certification authority keeping the binding for the
  deployments concerned, or cryptographic context that separates them. Without either, no
  cross-deployment replay exclusion may be claimed.
- Controls DOM-01 to DOM-09.
- If the existing authenticated bindings are insufficient: document the incompatibility and stop.
  No new receipt fields or protocols without a separate authorization.

### How it was applied (built, Measured)

The binding is enforced by the key-policy registry: one signed, hash-chained registry, that is, one
hash chain under the node's pinned head (`verification/ed25519_strict/key_registry.py`). The scope
is that chain, not the authority that signs it: one authority signing two chains admits the same
key in both (DOM-09). Details and the control
table are in `../probes/m3-key-policy/README.md` section 6.

- Each admission names its registration domain and is signed with it (entry format v2). Subjects and
  admissions are per domain.
- A key bound in one domain is refused in any other (DOMAIN_REBIND), whatever witness id, host, port
  or encoding it is listed under.
- The domain is authenticated:
  - a validator's is its certified chain's domain, from the trusted bootstrap;
  - an anchored witness's is pinned in its trusted startup configuration (sidecar v3,
    `trust.domain`).
- A node finds its configuration's admission only in its own domain.
- The readiness gate checks the candidate manifest against the registry in its domain.

| ID | Required | Result |
|---|---|---|
| DOM-01 | ACCEPT | **Measured**: accepted |
| DOM-02 | idempotent | **Measured**: the same entry, nothing appended; the same node start |
| DOM-03 | REFUSE | **Measured**: DOMAIN_REBIND |
| DOM-04 | REFUSE | **Measured**: REPIN (same domain), DOMAIN_REBIND (another) |
| DOM-05 | REFUSE | **Measured**: DOMAIN_REBIND for renamed endpoints and a torsion variant |
| DOM-06 | REFUSE under the qualified persistence model | **Measured**: REGISTRY_FORK against the published pin and the high-water mark. The limit is shown: a node with both rolled back accepts (Assumption A, Open) |
| DOM-07 | REFUSE where the shared registry applies | **Measured**: a real registration receipt from A verifies under none of B's keys. With the guard removed, it verifies in B |
| DOM-08 | mutation DETECTED | **Measured**: `domain_rebind_allowed` detected |
| DOM-09 | limitation REPRODUCED | **Measured**: two independent authorities each admit the key; both nodes start; A's receipt verifies in B. A second chain signed by A's own authority also admits the key in B |

Tests: `verification/test_ed25519_strict_key_registry.py`, 42 tests, OK (`suite.out`). The
failing-first run is `domain-red.out` (41 tests, 1 failure and 66 errors; the 42nd test, that a
validator uses its own certified chain's domain, was added after the contract review of 277af1b and
fails on a scratch copy whose validator domain is fixed to `woven.p5`). The policy-node suite (36)
and the readiness suite (13) pass with the domain.

### Why no stop was needed (Argued)

The correction uses only configuration-level signed bytes: registry entries and sidecars. Receipts,
requests and every runner message are unchanged, and the runner file is not edited. The existing
authenticated bindings suffice **within one registry**: the key decides which deployment may pin
it, and a receipt verifies only under its key. They do not suffice across registries. That
incompatibility is documented below (M3-RES-REG-DOMAIN) and is not closed by new fields.

## 3. Residual M3-RES-REG-DOMAIN and the M4 requirement

**M3-RES-REG-DOMAIN (Open; residual of M3).** The signed bytes of a protocol-2 or protocol-3
registration receipt (`registration_digest(validator)`) name no deployment domain. Two deployments
whose configurations are certified by different authorities, or by one authority in two
registries, can each pin the same witness key. A registration receipt from one then verifies in the
other. DOM-09 reproduces this. Within M3 it is excluded only by:
- one registry (one hash chain, pinned by every node) shared by the deployments concerned
  (enforced, DOM-03); a common authority alone is not enough, since it can sign two chains;
- the provisioning rule below, for everything outside that registry (not enforced).

**Provisioning rule (the offline operator and custody authority; documented, not enforced
here).** Generate fresh, unique witness Ed25519 keys per (deployment, validator_id, generation,
sig_policy), and never reuse a witness key across two deployments.

The registry enforces the (deployment, policy) part within one registry. It does not enforce the
per-validator or per-generation parts, and the current topology does not meet them:
- In the P5 testnet, one witness process holds one signing key (`seed_hex`) and serves the
  manifests of every validator of its deployment.
- The section 1 binding allows a key to serve several subjects, and several generations, under one
  policy (`test_the_same_key_under_the_same_policy_may_serve_many_subjects`; the AMBIGUOUS_GENERATION
  case).

Per-validator witness keys would need a witness to hold one key per validator, which is a change to
the witness and is not authorized. Per-generation fresh keys would also close the protocol-2
generation ambiguity. **The difference between the two owner documents is submitted for a ruling**
(section 6). Nothing was changed for it.

**M4 requirement (binding).** Every native Rust witness challenge, registration, seed answer and
advance receipt preimage must commit to (deployment_domain, genesis_roster_digest, validator_id,
witness_id, generation, sig_policy). Cross-deployment replay must then fail signature verification
even when an operator configures identical keys. Production stays NO-GO, gated on this M4 domain
binding and on O5 custody enforcement.

The optional offline multi-manifest linter in one owner document was not built. Within one
registry, DOMAIN_REBIND already refuses overlapping keys across deployments' manifests and seed
configs. Across registries a linter would see only the files it is given, and so would not change
the residual.

## 4. Production configuration authority

- A research registry is authorized. It demonstrates:
  - immutable key, policy and domain bindings;
  - authenticated configuration admission;
  - monotonic history;
  - rollback and reassignment refusal under the stated persistence assumptions;
  - explicit limits outside its certification scope.

  The registry above is that demonstration. Its authority is the research fixture and **not a trust
  root**.
- Production authority appointments, hardware custody and cross-deployment enforcement remain
  deployment acceptance obligations.
- The 3-of-5 threshold stays provisional until its non-equivocation mechanism and Byzantine fault
  assumptions are qualified (`authority-design-2026-12-06.md`).

## 5. Administrative corrections

| Finding | Ruling | Applied |
|---|---|---|
| `state.json` `updated` edited with `sed` in ac9ea0e | Waived; record the deviation; no churn commit | Recorded here and in `state.json`. Edits to `state.json`, `claims.jsonl` and `sources.json` use the Edit tool again |
| The date 2026-12-07 | Correct if the field is UTC | The `updated` field of `state.json` is the **UTC date** of the change. ac9ea0e was authored and committed at 2026-12-07 00:38:45 UTC (2026-12-06 19:38:45 EST). Kit summaries also give UTC (`finished ...Z`) |
| The kit records' header wording | Clarify by addition; never rewrite evidence or paths | The committed records are unchanged; their own preflight files show the paths. **d5c6520**: the header's "evidence directory /tmp/woven-vkit-d5c6520" is the **source workspace**, the clean clone the kit ran from (`--repo`); the **evidence directory** (`--out`) is `/var/tmp/vkit-out-d5c6520` (`full-run-d5c6520-preflight.out`, lines 31 and 32). **c6370bd**: the header's `/tmp/woven-vkit-c6370bd` is the parent of both, the source workspace `/tmp/woven-vkit-c6370bd/repo` and the evidence directory `/tmp/woven-vkit-c6370bd/out` (`full-run-c6370bd-preflight.out`, lines 30 and 31). `scripts/verify-kit/README.md` now defines both terms for new runs |

## 6. For the owner

1. **Per-(validator, generation) witness keys.** One document asks for fresh keys per (deployment,
   validator_id, generation, sig_policy). The other asks for a binding per (key, domain, policy).
   The second is enforced here. The first is not met by the current witness topology (section 3).
   Should it stay a provisioning rule for M4 deployments, or become a registry rule? A registry
   rule would refuse the P5 testnet's shared witness keys.
   **Resolved** by the owner's second review of 2026-12-07: keys per (D, W, V, G, P) are required
   for production; the P5 shared-seed fixture is retained as a research exception
   (`gate-a-acceptance-2026-12-07.md` section 2).
2. **Hosted CI** (Gate C): restore billing, then run all workflows on the final implementation
   candidate.
3. **5.1.0** (Gate B): held until 2026-12-13T06:38Z, then a new candidate, a full kit and hosted CI.

## 7. Standing locks

- Receipt-2 FROZEN.
- O1-32C NOT AUTHORIZED.
- M3-CUT-08 HOLD; O5.1 HOLD; L1 runtime HOLD.
- MS-T07 PARTIAL / OPEN.
- General authority and L1 expansion FROZEN.
- New receipt format NOT AUTHORIZED.
- M3 OPEN: final qualification phase.
- Production NO-GO.
