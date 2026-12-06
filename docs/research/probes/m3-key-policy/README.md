# M3 key-policy binding: one signing key, one verification policy (2026-12-06)

This record covers decision 2 of the owner's final M3 ruling of 2026-12-06: option (i), an
immutable verification-policy binding for each signing public key.

- Code: `verification/ed25519_strict/key_registry.py`, and its use at start-up in `policy_node.py`
  (sidecar format v2).
- Tests: `verification/test_ed25519_strict_key_registry.py`.
- Output:
  - `red.out` is the failing-first run, before the module existed.
  - `suite.out` is the passing run.

No wire byte changes. Receipt-2 stays FROZEN, there is no new receipt format, and no live key
migration is authorized.

Labels:
- **Measured**: a named test.
- **Argued**: read from the runner's source, at the lines cited.
- **Open**.

## 1. The rule (built, Measured)

    Bind(K, P1) and Bind(K, P2)  =>  P1 = P2

### The registry

The configuration authority keeps an append-only registry of signed entries, under STRICT-1 and
with their own tag:
- **admit** records one witness-cluster manifest or seed-service config: its subject, generation,
  policy, digest and four (witness, key) pairs.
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
| Existing strict key under its strict policy | allowed, across subjects | — | `test_the_same_key_under_the_same_policy_may_serve_many_subjects` |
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

16 checks have a planted mutation (`key_registry.MUTATIONS`). Each mutation is detected: its
scenario holds without it and is breached with it (`Mutations.test_every_mutation_has_a_scenario`).
The scenario set equals the mutation set:

- repin_allowed
- raw_key_binding
- retired_reuse_allowed
- stale_generation_allowed
- downgrade_allowed
- duplicate_key_allowed
- skip_entry_signature
- skip_chain_link
- skip_registration
- stale_config_allowed
- retired_config_allowed
- skip_head_pin
- skip_high_water
- ambiguous_generation_resolved
- policy_defaulted: a missing or unknown policy is defaulted to LEGACY-0 instead of refused
- skip_fork_check: the floor compares sequence numbers only, not the digest at the pinned entry

`policy_defaulted` and `skip_fork_check` were added after the contract review of a56afe2. Before
that, `skip_head_pin` and `skip_high_water` skipped the whole floor check, and their scenarios
tested rollback only, so the fork comparison had no mutation of its own.

These refusals have direct negative tests but no planted mutation:
- KEY_NOT_ADMITTED, ENTRY_AUTHORITY, ENTRY_SEQ, ENTRY_MALFORMED, KEY_UNDECODABLE;
- REGISTRY_MISMATCH, UNKNOWN_KEY, ALREADY_RETIRED, PIN_MALFORMED, REGISTRY_STATE.

The policy node's call to `startup_admission` is tested by `PolicyNodeIntegration` (a node without
a registry, or without a state path, does not start) and has no planted mutation.

### The policy node

- Sidecar format v2 adds `registry` and `trust.registry_head`.
- A validator or anchored witness with no registry, or no state path, does not start. The CLI
  exits with status 3.
- The 36 tests of the policy-node suite run with v2 sidecars (`policy_node_suite.out`: 36 tests,
  OK). Every cluster run shares one registry per run, admitting each node's configuration.

Tests:
- `PolicyNodeIntegration` (4 tests);
- the policy-node suite, unchanged in its assertions, with its fixtures moved to v2.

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

## 4. The remaining incompatibility (Argued; the refusal is kept)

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

## 5. Not shown

- **Authority non-equivocation and production custody.** These are decision 3, a design direction
  only.
- **Rollback of the trusted configuration together with the high-water file.** This is
  Assumption A.
- **The registry for validator (consensus) keys.** Validator keys follow the certified-roster rules
  (decisions 1 and 2 of the earlier ruling). The VOTE and PROPOSAL bodies name domain and epoch, so
  the epoch's certified policy is recovered from the bytes.
