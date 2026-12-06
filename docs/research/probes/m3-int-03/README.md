# M3-INT-03 and M3-INT-05: certified-context policy dispatch, a research model (2026-12-06)

This implements the owner's ruling of 2026-12-06 (`../../m3-int/ruling-2026-12-06.md`) as a research
model, not an integration.

| | Path |
|---|---|
| Model | `verification/ed25519_strict/policy_context.py` |
| Suite | `verification/test_ed25519_strict_policy_context.py` (25 tests) |
| Planted faults | `plant_faults.py` (11 faults) |

Labels: **Measured** (a named run on this machine), **Argued**, **Open**.

## 1. What the model does

- **The roster carries the policy.** `CertifiedRoster` has a mandatory `sig_policy`, either
  `WOVEN-ED25519-LEGACY-0` (a proposed identifier; owner to confirm) or `WOVEN-ED25519-STRICT-1`.
  - Its digest commits to the policy.
  - A strict roster admits only keys that pass the strict A clauses (the specification model's
    clauses, in the policy's order).
  - An unknown policy is refused.
- **Epoch change.** The certificate's body binds the domain, the predecessor (epoch and digest) and
  the successor (epoch and digest).
  - It is verified under the **predecessor's** policy, with a per-axis quorum of the predecessor's
    roster (3 of 4).
  - The successor must be epoch + 1 in the same domain, and its policy rank may not decrease. So
    legacy to strict is allowed, and strict to legacy is refused even with a valid certificate.
  - A refused change leaves the state unchanged.
- **Dispatch.** A consensus signature is verified under the policy of the epoch **its own signed
  bytes** name (the runner's VOTE and PROPOSAL bodies carry `epoch`).
  - A claimed epoch that differs is refused.
  - An epoch the node has not certified is refused without calling any verifier.
- **Cache.** The cache key is length-prefixed and starts with the policy identifier
  (strict-policy.md §8).
- **Failures.** A verifier failure is a rejection and is not cached. There is no fallback.
- **Signing.** Only the active epoch authorizes new signing. Historical contexts stay verifiable.
- **Verifiers:**
  - legacy: the pinned runner's `ed25519_verify_any`, loaded unedited;
  - strict: the canonical boundary's production path, `woven-strict-diff --production`.
- **Signed bytes.** Vote bodies are the runner's own `SignedVote.body_bytes()`.

## 2. Result (Measured; `suite.out`, `faults.out`)

All 25 tests passed (`suite.out` lines 32 and 34), run with `WOVEN_STRICT_DIFF_BIN` naming the
repository build (`518b28fb…5f54`).

| Owner or assessment item | Test | Outcome |
|---|---|---|
| M3-CUT-01: a strict roster with a bad key | `test_a_strict_roster_refuses_keys_outside_the_prime_order_subgroup` | identity, order-8, mixed-order and non-canonical keys are refused at `KEY_NOT_ADMITTED`, naming the member; the same keys pass a legacy roster (control) |
| M3-CUT-02: legacy to strict, then strict to legacy | `test_legacy_to_strict_to_strict_is_accepted`, `test_strict_to_legacy_is_refused_even_with_a_valid_certificate` | 1 to 2 to 3 accepted; strict to legacy refused at `DOWNGRADE` |
| Successor rules | `test_successor_rules`, `test_a_certificate_needs_a_quorum_on_each_axis` | epoch gap, domain change, an inadmissible successor key, 2 of 4 Warp signers, and an outsider are all refused |
| Policy substitution | `test_policy_substitution_breaks_the_certificate` | Signatures certifying a strict successor do not certify a legacy one, because the digest binds the policy. Legacy to legacy is legal by rank, so only the binding catches this |
| The predecessor's policy authorizes the transition | `test_the_predecessor_policy_verifies_the_transition` | A quorum needing the R = identity signer certifies 1 to 2 (legacy predecessor) and does not certify 2 to 3 (strict predecessor) |
| M3-CUT-03: historical context | `test_historical_context_survives_the_cut_over` | After the cut-over, the R = identity vote is accepted in epoch 1 and rejected in epoch 2; an honest epoch-2 vote is accepted |
| M3-CUT-04: cache isolation | `test_cache_isolation_between_policies` | After a legacy accept, the strict lookup misses the cache, calls the boundary, and rejects; a repeat is a hit |
| Unauthenticated epoch selector | `test_the_signed_epoch_selects_the_policy_not_a_claimed_one` | A claimed epoch differing from the signed one is refused, even for an honest vote |
| Stale roster cache | `test_a_stale_roster_cache_rejects_and_never_falls_back` | An uncertified epoch is rejected with no verifier call |
| Legacy fallback | `test_a_failing_strict_verifier_is_a_rejection_not_a_legacy_fallback` | A raising strict provider gives a rejection with no legacy call; a missing provider fails construction |
| Reuse of a historical context for signing | `test_a_historical_context_authorizes_no_new_signing` | epoch 1 gives `RETIRED_CONTEXT`, epoch 3 gives `UNKNOWN_EPOCH` |
| Removal of the boundary (non-vacuity) | `BoundaryRemoval` (2 tests), `test_a_policy_blind_cache_is_detected`, `test_an_unauthenticated_epoch_selector_is_detected` | Legacy substituted for strict, a strict epoch dispatched to legacy, a policy-blind cache key, and a trusted claimed epoch each let the R = identity vote through. Each test runs the same reporting check as its positive counterpart against the faulty context and asserts the exact violations: `historical_violations` (both boundary removals), `cache_isolation_violations` (policy-blind cache) and `claimed_epoch_violations` (trusted claimed epoch). The last two checks became reporting functions after the contract review of 2026-12-06. Before that, those two tests showed only the wrong verdict |

**Planted faults in the model (`faults.out`): 11 of 11 caught.** Each one removes or alters one rule:

- downgrade check;
- strict admission;
- certificate verified under the successor's policy;
- legacy fallback on failure;
- stale epoch mapped to the active one;
- claimed-epoch mismatch ignored;
- historical signing allowed;
- digest without the policy;
- quorum of 1;
- successor check;
- unknown policy accepted.

## 3. What this does and does not establish

- **Measured:** the model's rules and their negative controls, on the runner's real vote bytes,
  with the canonical boundary as the strict verifier.
- **Argued:**
  - If a node selects the verifier only from certified contexts named by the signed bytes, honest
    nodes with the same certified rosters choose the same policy for the same input.
  - M3-MIXED measured no disagreement under the epoch-pinned rule, which is the same property.
- **Open:**
  - **Not an integration.** No node runs this dispatcher.
  - **Formats.** The certified roster and epoch-change formats are research framings, not
    authorized wire formats (strict-policy.md §7 rule 1). The runner's roster is pinned.
  - **Admission.** Key admission uses the specification model, because the boundary binary has no
    key-only entry point. The Rust `admit_public_key` exists but has no CLI.
  - **Proposed identifiers.** `WOVEN-ED25519-LEGACY-0` and the per-axis quorum rule for the
    certificate are proposals.
  - **Witnesses and seeds.** Not modelled (M3-INT-06; see the ruling assessment §6).
  - **Hosted CI.** The suite passed in crypto run 47664027879 (f85b387, job `strict-ed25519`).

## 4. Reproduction

From a temp directory:

```
python3 -I <repo>/verification/test_ed25519_strict_policy_context.py
python3 -I <repo>/docs/research/probes/m3-int-03/plant_faults.py <repo> <empty workdir>
```
