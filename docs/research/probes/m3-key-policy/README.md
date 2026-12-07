# M3 key-policy binding: one signing key, one verification policy (2026-12-06)

This record covers decision 2 of the owner's final M3 ruling of 2026-12-06: option (i), an
immutable verification-policy binding for each signing public key.

- Code: `verification/ed25519_strict/key_registry.py`, and its use at start-up in `policy_node.py`
  (sidecar format v2; v3 since 2026-12-07, which adds a witness's `trust.domain`).
- Tests: `verification/test_ed25519_strict_key_registry.py`.
- Output:
  - `red.out` is the failing-first run, before the module existed.
  - `suite.out` is the passing run.

The registration-domain extension (section 6) covers Gate A of the owner's M3 final candidate
review of 2026-12-07 (M3-AUTH-DOMAIN; `../../m3-int/domain-ruling-2026-12-07.md`).
- Its failing-first run is `domain-red.out`; `suite.out` is the passing run after it.

No wire byte changes. Receipt-2 stays FROZEN, there is no new receipt format, and no live key
migration is authorized.

Labels:
- **Measured**: a named test.
- **Argued**: read from the runner's source, at the lines cited.
- **Open**.

## 1. The rule (built, Measured)

    Bind(K, P1) and Bind(K, P2)  =>  P1 = P2

Since 2026-12-07, within one registry (section 6):

    Bind(K, D1, P1) and Bind(K, D2, P2)  =>  D1 = D2 and P1 = P2

### The registry

The configuration authority keeps an append-only registry of signed entries, under STRICT-1 and
with their own tag:
- **admit** records one witness-cluster manifest or seed-service config: its registration domain,
  subject, generation, policy, digest and four (witness, key) pairs. Entry format v2 (tag
  `.../key-policy-registry-entry/v2`); a v1 entry, which names no domain, is refused.
- **retire** records keys that may never be authorized again.

Each entry carries its index and the digest of the entry before it.

Every verifier replays the whole chain. A binding the authority signed in breach of the rule is
therefore refused by every node.

### The key

The key is bound by a canonical fingerprint, SHA-256 over the encoding of [8]A:
- Two encodings of one point (y and y + p) are the same key.
- One point, with or without a torsion component, is the same key.
- So no re-encoding or torsion variant of a LEGACY-0 key can be pinned again under STRICT-1
  (`test_a_torsion_variant_is_the_same_key`).

### Refusal codes

| Operation (the ruling's table) | Result | Code | Test |
|---|---|---|---|
| Existing legacy key under its historical policy | allowed; its policy stays LEGACY-0 even after retirement | — | `test_the_migration_path_is_fresh_keys_at_a_new_generation`, `test_a_retired_key_is_never_authorized_again_and_keeps_its_policy` |
| Existing strict key under its strict policy | allowed, across subjects of one domain | — | `test_the_same_key_under_the_same_policy_may_serve_many_subjects` |
| A key bound in one registration domain, admitted in another | refused, under any witness id or endpoint | DOMAIN_REBIND | `RegistrationDomain` (section 6) |
| Legacy key re-pinned as strict | refused | REPIN | `test_one_key_one_policy_in_both_directions` |
| Strict key re-pinned as legacy | refused | REPIN | same |
| Newly admitted strict key | allowed, after strict admission | KEY_NOT_ADMITTED otherwise | `test_strict_admission_applies_to_strict_entries` |
| Retired credentials reused | refused | RETIRED_KEY | `test_a_retired_key_is_never_authorized_again_and_keeps_its_policy` |
| Unknown or ambiguous policy binding | refused | MISSING_POLICY, UNKNOWN_POLICY, DUPLICATE_KEY | `test_the_policy_is_never_missing_unknown_or_defaulted`, `test_two_witnesses_of_one_configuration_cannot_share_a_key` |
| A subject's policy downgrade, or an old generation | refused | DOWNGRADE, STALE_GENERATION | `test_generations_only_grow_and_policies_never_fall` |

## 2. Surviving cache replacement, rollback, backup restoration and recovery (built, Measured)

A policy node starts only if all of these hold (`startup_admission`, run before the runner
starts):

1. The registry replays: each entry is signed, its sequence number and link are correct, and every
   rule in section 1 holds.
2. It is at least the pinned head in the trusted startup configuration (`trust.registry_head`), and
   agrees with it. Otherwise the code is REGISTRY_ROLLBACK or REGISTRY_FORK.
3. It is at least the node's own high-water mark (`--registry-state`), and agrees with it. The
   codes are the same.
4. The pinned manifest or seed config is its subject's current admission (NOT_REGISTERED,
   REGISTRY_MISMATCH, STALE_CONFIG), and none of its keys is retired (RETIRED_KEY).

Only then is the high-water mark raised, by an atomic write.

| Threat | What holds | Test |
|---|---|---|
| Cache replacement | The binding is recomputed from signed entries at every start. Two replays give the same bindings, and no cache is trusted | `test_losing_every_cache_keeps_the_binding_and_the_pin_floor` |
| Registry rollback (an older prefix is presented) | Refused below the pinned head, and below the high-water mark | `test_the_registry_cannot_be_older_than_the_pin_or_fork_from_it`, `test_the_high_water_mark_refuses_rollback_and_fork_after_a_start` |
| The high-water file is lost (reinstall, cache wipe) | The pinned head is still a floor | `test_losing_every_cache_keeps_the_binding_and_the_pin_floor` |
| The high-water file is corrupt | Fail closed (REGISTRY_STATE) | `test_a_corrupt_state_file_fails_closed` |
| Restart and recovery | The same inputs give the same policy. A restarted node keeps its high-water file. In the cluster runs, the restarted validator w1 reuses its admission | `test_losing_every_cache_keeps_the_binding_and_the_pin_floor`; `Clusters` (strict_genesis, restart w1) in the policy-node suite |
| A restored backup that rolls back the trusted configuration and the high-water file together | **Assumed, not provided.** Rollback-resistant storage is Assumption A (the anchor work, O5). Every older configuration still satisfies the binding, because bindings never change. What such a rollback can bring back is a retired key or a superseded generation | **Open** (Assumption A) |
| Authority equivocation (two signed forks shown to two nodes) | Each node detects a fork against its own pin and high-water mark only. Non-equivocation across nodes is an obligation of the production authority | **Open** (decision 3, `../../m3-int/authority-design-2026-12-06.md`) |

### Mutations

Every refusal code of the registry has a planted mutation (`key_registry.MUTATIONS`, 28 in all)
that disables it **at every site that raises it**. Each mutation is detected: its scenario holds
without it and is breached with it (`Mutations.test_every_mutation_has_a_scenario`). The scenario
set equals the mutation set (`test_the_scenarios_cover_exactly_the_mutations`).

A code raised at several sites has one case per site. Without the mutation each case must be
refused with that code and with its site's own detail message; with it, every case must be
accepted (`sites` in the test file). `test_every_refusal_code_has_a_mutation_with_one_case_per_raising_site`
checks that every code in `RegistryError.CODES` is raised, mapped to its mutations, and gated at
least as many times as it is raised.

| Code | Mutation | Sites (cases) |
|---|---|---|
| REPIN | repin_allowed | 1 |
| DOMAIN_REBIND | domain_rebind_allowed (DOM-08) | 1 |
| (fingerprint) | raw_key_binding: bind the raw bytes, not the cofactor-cleared point | 1 |
| RETIRED_KEY | retired_reuse_allowed (an admission); retired_config_allowed (the node's configuration) | 2 |
| STALE_GENERATION | stale_generation_allowed | 1 |
| DOWNGRADE | downgrade_allowed | 1 |
| DUPLICATE_KEY | duplicate_key_allowed | 1 |
| ENTRY_SIGNATURE | skip_entry_signature | 1 |
| ENTRY_PREV | skip_chain_link | 1 |
| NOT_REGISTERED | skip_registration | 1 |
| STALE_CONFIG | stale_config_allowed | 1 |
| REGISTRY_ROLLBACK | skip_head_pin (the pin floor); skip_high_water (the high-water floor) | 1, from 2 callers |
| REGISTRY_FORK | skip_fork_check | 1 |
| AMBIGUOUS_GENERATION | ambiguous_generation_resolved | 1 |
| MISSING_POLICY, UNKNOWN_POLICY | policy_defaulted: default to LEGACY-0 | 3 (null, unknown, field absent) |
| KEY_NOT_ADMITTED | strict_key_admission_skipped | 1 |
| ENTRY_AUTHORITY | foreign_authority_accepted: verify under the envelope's own key | 1 |
| ENTRY_SEQ | seq_unchecked | 1 |
| ENTRY_MALFORMED | shape_unchecked | 11 sites, 29 cases: one per condition (registry not a list; envelope or key pair not an object; an unknown field in the envelope, the body or a key pair; unknown op; format version wrong (1, the format before domains) or not an integer; entry kind; domain empty or not a string; config kind unknown or not a string; subject empty or not a string; generation negative, boolean or fractional; config digest upper-case or null; number of keys; witness id empty or not a string; key spelling; repeated witness id; retirement unsorted, empty or with a repeated key) |
| KEY_UNDECODABLE | undecodable_key_bound | 2 (not 32 bytes; not a curve point) |
| REGISTRY_MISMATCH | mismatch_unchecked | 1 |
| UNKNOWN_KEY | unknown_retire_allowed | 1 |
| ALREADY_RETIRED | double_retire_allowed | 1 |
| PIN_MALFORMED | pin_ignored | 1 (2 cases: a malformed pin, no pin) |
| REGISTRY_STATE | state_failure_ignored | 5 (no path; unreadable; not JSON; malformed; cannot write) |
| UNBOUND_KEY | unbound_key_defaulted | 3 (no binding; not a key; no manifest of the validator) |

History, after the contract reviews:
- of a56afe2: `policy_defaulted` and `skip_fork_check` were added. Before that, `skip_head_pin` and
  `skip_high_water` skipped the whole floor check, and their scenarios tested rollback only.
- of 6d41547: the last 11 mutations were added, the absent-policy site of `policy_defaulted` was
  gated (it had none), and the per-site cases were introduced. A failing-first run showed 13
  failures. Writing them also found a defect: signed entries with an unhashable `config_kind` or
  unhashable retired keys raised an uncaught TypeError instead of a refusal. They are now refused
  with ENTRY_MALFORMED (`test_values_of_the_wrong_type_are_refused_with_a_stable_code`, which
  failed first with 4 errors).

Every condition that can let an entry through is disabled by its code's mutation, and has its own
case. A few conditions are not, because they are guards: under the mutation they keep the code that
follows from raising an exception. They are:
- a list or object as the domain, config kind, subject, digest or witness id (an unhashable key);
- a non-numeric generation (it is compared);
- a key list that is not a list;
- missing fields (they are read);
- a retired-key list that is not a list;
- a retired key that is not a string;
- the type, length and hex parts of the key-spelling check (`_key_bytes`), which under the mutation
  still refuses anything that is not 64 hex digits.

The contract re-review of d5c6520 checked every raise site for ungated conditions, named the last
two of this list, and removed each guard alone in a scratch copy: no entry was accepted (48 inputs
for the first five; TypeError or KEY_UNDECODABLE for the last two).

Removing a guard on its own never lets an entry through:
- either a gated check refuses the same input (the generation, the identifiers and the key list are
  checked again by the gated conditions; a non-string retired key is refused by the key-spelling
  check);
- or the replay raises an exception (missing fields, unhashable values).

`test_values_of_the_wrong_type_are_refused_with_a_stable_code` shows that each is refused with
ENTRY_MALFORMED.

The contract re-review of 1734c2b found six of these conditions still unmutated and wrongly called
type guards: an unknown key-pair field, the config digest's spelling, a subject of 7, a generation of
true or 1.5, and a witness id of 7. A failing-first run against 1734c2b showed 9 cases still refused
under `shape_unchecked`: those six, plus a config kind of 7, a key pair given as a list of pairs,
and a null config digest. All are now accepted under the mutation and refused without it.

The policy node's call to `startup_admission` has the policy-node mutation
`skip_registry_admission`. Its scenario in the policy-node suite is a validator and an anchored
witness whose registries do not admit their configurations. Without the mutation both refuse to
start (NOT_REGISTERED); with it, both start. `policy_node.MUTATIONS` now has 14 entries; the
INT-04 record (`../m3-int-04/README.md`) lists the 13 of its time.

### The policy node

- Sidecar format v2 adds `registry` and `trust.registry_head`. Format v3 (2026-12-07) adds a
  witness's `trust.domain`: a non-empty string for an anchored witness, null otherwise. A validator
  takes its domain from its certified chain.
- A validator or anchored witness with no registry, or no state path, does not start. The CLI
  exits with status 3.
- The 36 tests of the policy-node suite run with v3 sidecars (`policy_node_suite.out`: 36 tests,
  OK). Every cluster run shares one registry per run, admitting each node's configuration into the
  P5 chain domain `woven.p5`.

Tests:
- `PolicyNodeIntegration` (7 tests, three of them for the domain; one fails if a validator's
  domain is a fixed string instead of its certified chain's, checked on a scratch copy);
- the policy-node suite, unchanged in its assertions, with its fixtures moved to v3.

## 3. What the unchanged signed bytes distinguish (Argued)

These are the runner's signed bodies (`sign_witness_receipt`, lines 1744 to 1774), and the digests
they carry (lines 1303 to 1322).

| Context | Protocol 2 receipt `{v,w,k,h,seq,mr,lr,lv,d}` | Protocol 3 receipt `{v,w,g,c,k,h,seq,mr,lr,lv,d,sd,ao,n}` |
|---|---|---|
| Witness | `w`, and the pinned key | `w`, and the pinned key |
| Policy | **not in the bytes**: from the key, uniquely, by the binding (section 1) | the same |
| Operation | `k` (the validator), `h`, `seq`, and `d`. For a vote or advance, `d` is domain-bound (`vote_digest` covers the vote body, including its domain; `advance_digest` names the domain) | the same, plus `sd`, and `n` for seeding |
| Generation | **not in the bytes** | `g` |
| Chain domain | inside `d` for vote and advance operations; **not** for a registration (`registration_digest(validator)`, line 1318, has no domain) | the same |

Within the authorized scope, the bytes are sufficient:
- One immutable manifest is pinned per (validator, generation).
- Receipts are verified live, against the request just sent. `parse_witness_reply` is reached only
  from `rpc_one`. No receipt is stored and judged later (`../m3-int-06/README.md` §2).

With option (i), a receipt's policy is recovered from its key, and a cross-policy replay is
impossible. The receipt verifies only under the key that signed it, and that key has exactly one
policy.

## 4. The remaining incompatibility (Argued; item 1 refused; item 2 refused within one registry since 2026-12-07, not across registries)

### 1. Protocol-2 generation

A protocol-2 receipt does not name its manifest generation. Suppose a key serves two generations
under the same policy, which the binding allows. Then a historical verifier cannot tell from the
bytes which generation produced a receipt.

`protocol2_generation` refuses such a receipt with AMBIGUOUS_GENERATION (Measured,
`test_a_protocol_2_generation_is_recovered_only_when_unambiguous`). The mutation
`ambiguous_generation_resolved`, which guesses instead, is detected.

No consumer of the runner asks this question today.

### 2. Registration across domains

A registration receipt (seq 0) carries `registration_digest(validator)`, with no chain domain.
Suppose the same witness key and validator id were used in two deployments. Then a registration
receipt from one would verify in the other.

The registry is per authority, so it cannot see a key reused by another deployment. Within one
deployment the case does not arise.

Closures, none of them authorized now:
- a configuration rule that a witness key serves one deployment;
- fresh keys per generation, which would also close item 1;
- the policy-versioned and domain-bound receipt preimages the ruling defers to M4.

Both items are submitted for a separate ruling, as decision 2 directs. No signed byte was changed.

What is refused in code differs between the two:
- Item 1 is refused: AMBIGUOUS_GENERATION.
- Item 2 is **not** refused by any code. It is excluded only by the configuration rule that a
  witness key serves one deployment, and nothing here enforces that rule.

**Update, 2026-12-07** (the owner's ruling M3-AUTH-DOMAIN; section 6). The configuration rule is
now enforced within one registry: a key bound in one deployment's registration domain is refused in
any other (DOMAIN_REBIND), so a deployment that shares the registry cannot pin a reused key, and a
registration receipt from another deployment verifies under none of its keys (DOM-07). Across
registries (separate hash chains, whether one authority or two signs them) it is still **not**
refused (DOM-09). That case
is residual M3-RES-REG-DOMAIN, closed cryptographically only by the M4 domain-bound preimages.
No signed byte was changed.

## 5. Not shown

- **Authority non-equivocation and production custody.** These are decision 3, a design direction
  only.
- **Rollback of the trusted configuration together with the high-water file.** This is
  Assumption A.
- **The registry for validator (consensus) keys.** Validator keys follow the certified-roster rules
  (decisions 1 and 2 of the earlier ruling). The VOTE and PROPOSAL bodies name domain and epoch, so
  the epoch's certified policy is recovered from the bytes.

## 6. The registration domain (M3-AUTH-DOMAIN, 2026-12-07; built, Measured)

The owner's ruling: `../../m3-int/domain-ruling-2026-12-07.md`.

    Bind(K, D1, P1) and Bind(K, D2, P2)  =>  D1 = D2 and P1 = P2      (within one registry)

- K is the fingerprint of section 1, so another encoding, a torsion variant or a renamed endpoint
  is the same key.
- D is authenticated. A validator's is its certified chain's domain (the trusted bootstrap's). An
  anchored witness's is pinned in its trusted startup configuration (`trust.domain`).
- Each admission names its domain, and is signed with it. Subjects and admissions are per domain.
  A node finds its configuration's admission in its own domain only, so an admission in another
  domain, an empty domain or a domain that is not a string is NOT_REGISTERED.
- P is the policy of section 1.

| ID | Control | Required | Result | Test (`RegistrationDomain`, unless named) |
|---|---|---|---|---|
| DOM-01 | Fresh key in its certified deployment | ACCEPT | accepted; `domain_of` and `policy_of` are (A, STRICT-1); its registration receipt verifies | `test_dom01_a_fresh_key_is_accepted_in_its_certified_domain` |
| DOM-02 | Exact registration replay in the same context | idempotent | the authority's `admit` returns the same entry and appends nothing; a second node start gives the same head, bindings and high-water file; the receipt verifies again. A chain carrying the admission twice is refused (STALE_GENERATION) | `test_dom02_an_exact_re_registration_in_the_same_context_is_idempotent` |
| DOM-03 | Same key, different deployment | REFUSE | DOMAIN_REBIND for the same manifest, one key reused, and a seed config, at the authority and on a node's replay. B with fresh keys starts | `test_dom03_the_same_key_in_another_domain_is_refused` |
| DOM-04 | Same key, different verification policy | REFUSE | REPIN in the same domain; DOMAIN_REBIND in another | `test_dom04_the_same_key_under_another_policy_is_refused` |
| DOM-05 | Modified endpoint identifier concealing a reused key | REFUSE | DOMAIN_REBIND with other witness ids, hosts, ports and certificates, and with a torsion variant | `test_dom05_a_renamed_endpoint_does_not_hide_a_reused_key` |
| DOM-06 | Historical registry restoration permitting reassignment | REFUSE under the qualified persistence model | the restored registry (the key admitted to B) is REGISTRY_FORK against the published pin, and against A's high-water mark. **Limit shown**: a node whose pin and high-water file are both rolled back accepts it (Assumption A, and authority non-equivocation; both Open) | `test_dom06_restoring_an_older_registry_cannot_reassign_a_key` |
| DOM-07 | Artifact from another deployment | REFUSE where the shared registry applies | A's registration receipt, signed by the pinned runner's code, verifies in A and under none of B's keys (the runner's own `parse_witness_reply`). With the guard removed, B pins A's key and the receipt verifies in B | `test_dom07_a_registration_receipt_from_another_deployment_is_refused` |
| DOM-08 | Remove the domain-binding guard | mutation DETECTED | `domain_rebind_allowed` is detected | `test_dom08_removing_the_domain_guard_is_detected`; `Mutations` |
| DOM-09 | Independent registries, no shared uniqueness authority | limitation REPRODUCED | two authorities each bind the key in their own domain; both nodes start; A's receipt verifies in B. A node pinning A's authority refuses B's registry (ENTRY_AUTHORITY). A second chain signed by A's own authority also admits the key in B: the scope is one registry (one hash chain under the node's pin), not one authority | `test_dom09_independent_registries_cannot_enforce_uniqueness_LIMITATION` |

Also:
- `Historical`: asked from another domain, `protocol2_generation` is UNBOUND_KEY.
- `PolicyNodeIntegration`: a validator's registry admitting its manifest in another domain is
  NOT_REGISTERED; a witness's pinned domain is checked the same way, and a missing, null, empty or
  non-string domain for an anchored witness is SIDECAR_MALFORMED.
- The readiness gate takes the domain (`readiness.assess(..., domain=)`), and refuses a candidate
  whose keys are bound in another domain (DOMAIN_REBIND; `test_ed25519_strict_readiness.py`).

What this does not provide:
- **Cross-deployment exclusion between registries** (DOM-09). Separate registry databases are not
  a global uniqueness property. It needs one registry shared by the deployments concerned (one
  hash chain that every node pins; a common authority alone is not enough, since it can sign two
  chains), or signed bytes that name the domain (M4).
- **Rollback of the trusted pin with the high-water file** (DOM-06): Assumption A.
- **Authority equivocation**: one authority signing two registries.

Runs: `domain-red.out` is the failing-first run (41 tests, 1 failure and 66 errors, before the
module took a domain); `suite.out` is the passing run (42 tests, OK, after the contract review of
277af1b added the same-authority second chain to DOM-09 and a validator chain-domain test).
