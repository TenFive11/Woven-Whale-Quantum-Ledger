# M3 STRICT-1 readiness: every witness proves strict-canonical signing before pinning (2026-12-06)

This record covers decision 4 of the owner's final M3 ruling of 2026-12-06: mandatory canonical
signing before STRICT-1 activation. It is a migration acceptance condition. It activates nothing.

- Code: `verification/ed25519_strict/readiness.py`.
- Tests: `verification/test_ed25519_strict_readiness.py`.
- Output:
  - `red.out` is the failing-first run, before the module existed.
  - `suite.out` is the passing run, with its `--report` lines.

Labels:
- **Measured**: a named test or run.
- **Argued**.
- **Open**.

## 1. Why (Measured earlier)

A witness key that passes strict admission can still sign non-canonically, for example with
R = identity. Strict clients reject that witness's receipts while its process and its connection
stay healthy, so to them it is unavailable.

The M3-INT-04 run `strict_witness_startup` showed this: one such witness stalls a fresh STRICT-1
start, exactly as a stopped witness does (`../m3-int-04/README.md` §3). Readiness is 4 of 4. The
operational quorum stays 3 of 4.

## 2. The gate

`readiness.assess` runs these checks in order. The first three are static.

| # | Check | Refusal | Test |
|---|---|---|---|
| 1 | The candidate names WOVEN-ED25519-STRICT-1 | NOT_STRICT (a wrong policy) | `test_only_a_strict_registrable_manifest_with_admitted_keys_is_assessed` |
| 2 | It validates: four endpoints, one policy, strict admission of every key | KEY_NOT_ADMITTED, MIXED_POLICY, CONFIG_MALFORMED | same (a mixed-order key) |
| 3 | The key-policy registry would admit it next (a dry run) | REPIN, RETIRED_KEY, STALE_GENERATION, DOWNGRADE | same (a key bound to LEGACY-0; a stale generation) |
| 4 | The same number of challenges for each of the four witnesses, each issued for this manifest | CHALLENGES_MALFORMED | `test_challenges_must_be_complete` |
| 5 | Each reply is bound to its challenge, and its signature passes the strict boundary | NO_REPLY, NOT_BOUND, MALFORMED_RECEIPT, the boundary's reason (for example R_IDENTITY), VERIFIER_FAILED | `Live` |
| 6 | Ready means all 4 witnesses, each with every challenge accepted | not ready | `Live` |

### The challenges

A challenge is fresh and context-bound:

    digest = SHA-256(TAG_CHALLENGE || canonical({manifest digest, witness id, index, nonce}))

The nonce is 32 random bytes. Each challenge travels in a real protocol message, over the runner's
own pinned-mTLS witness client, from a dedicated probe identity that the witnesses pin like a
validator:

- **Unanchored witness (protocol 2).** An ADVANCE for the probe key at its next sequence number,
  with `op_digest` set to the digest. The signed receipt covers k, h, seq and d.
- **Anchored witness (protocol 3).** A QUERY for the probe key, with the nonce set to the digest.
  It is read-only, and the signed receipt covers the nonce and the generation.

A readiness receipt names the probe key, never a validator, so it never counts as a validator's
receipt (Argued: the signed body's `k`).

### The strict boundary

The boundary is `woven-strict-diff --production`, which runs the Rust kernel's
`strict::admit_public_key` and then `conformance::verify_admitted_bytes`.

One ruling text names this `woven_kernel::strict::strict_verify`. No function by that name exists:
the production path is the pair above, and it is the same path the policy node uses for every
STRICT-1 verdict.

The probe also passes every raw reply through the policy node's own witness path, with the
candidate manifest, and records that verdict. In every measured run it agreed with the gate.

## 3. Results (Measured, `suite.out`)

These runs used the unedited runner's TestnetRig: four witness daemons, 8 challenges each.

| Run | Ready | Per witness | Policy-node path |
|---|---|---|---|
| Four honest unanchored witnesses | **yes** | 8/8 each | 32/32 accepted, all `strict-boundary` verdicts under STRICT-1 |
| wit4 signs R = identity | **no** | wit1 to wit3 8/8; wit4 0/8, every reason R_IDENTITY | 24/32 (wit4 refused). The control: the runner's legacy verifier accepts all 8 of wit4's replies |
| Four honest anchored witnesses (protocol-3 QUERY with nonce) | **yes** | 8/8 each | 32/32 |
| After restarting all four witnesses, with new challenges and a new probe node | **yes** | 8/8 each | every verdict STRICT-1 |
| Once admitted: a restart from the signed registry and the high-water file alone | STRICT-1 recovered for all 4 keys; a registry rolled back to before the admission is refused (REGISTRY_ROLLBACK) | — | — |
| Replies from the first run against the restarted run's challenges | **no** | 0/8 each (NOT_BOUND) | — |
| A strict boundary that always fails | **no** | 0/8 each (VERIFIER_FAILED; no fallback) | — |

### Mutations

Each of the 7 checks has a planted mutation (`readiness.MUTATIONS`). Each is detected, and the
scenario set equals the mutation set:

- three_of_four
- first_challenge_only
- skip_challenge_binding
- fixed_nonce
- legacy_fallback
- skip_registry_check
- skip_policy_check

## 4. The ruling's six readiness items

| Item | Where |
|---|---|
| Strict public-key admission | check 2 |
| Valid canonical signatures over actual protocol messages | checks 5 and 6: ADVANCE and QUERY receipts of the unedited witness daemons |
| Strict verification of protocol-2 receipts and applicable RPC responses | protocol-2 ADVANCE receipts, and protocol-3 QUERY receipts, at the strict boundary |
| Correct authenticated policy and configuration binding | checks 1 and 3; challenges bound to the manifest digest |
| Restart and recovery persistence of the configured policy | `test_the_admitted_policy_survives_a_restart_from_disk`: the policy is recovered from the signed registry and the high-water file, and rollback is refused (`../m3-key-policy/README.md` §2). The restart run shows something different: the witnesses still conform after a restart. Its manifest is held in memory, so it does not show persistence |
| Rejection of stale configurations, wrong policies and unauthorized fallback | STALE_GENERATION, NOT_STRICT, REPIN, the failing-boundary run, and the `legacy_fallback` mutation |

## 5. Not shown

- **Activation.** No manifest was pinned to a running validator. M3-CUT-08 stays on HOLD.
- **Future signatures.** Readiness shows conformance on 8 fresh messages per witness, not on every
  future signature. Runtime strict verification remains the control (owner ruling).
- **The probe identity in production.** It would have to be certified by the configuration
  authority, and removed or segregated after acceptance. That is part of the production authority
  work (decision 3), which is not implemented.
- **Exact-target recovery availability with 3 of 4.** The ruling notes that three admissible
  witnesses may not suffice for every exact-target recovery state. That is not analysed here;
  readiness requires 4 of 4, so it does not depend on it.
