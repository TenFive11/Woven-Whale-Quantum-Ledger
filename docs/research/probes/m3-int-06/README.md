# M3-INT-06: witness and seed policy certification, and whether unchanged signed bytes can tell contexts apart (2026-12-06)

The owner's ruling of 2026-12-06, decision 3 (M3-AUTH), sets these rules:
- The frozen witness and seed formats are kept (protocols 2 and 3).
- `sig_policy` is named in the pinned endpoint and peer records.
- A validator-local, immutable WitnessClusterManifest is fixed per (validator_id, generation),
  pinned by digest, and shared by `parse_witness_reply` and `verify_seed_answers`.
- All 4 endpoints have one policy. Strict key admission applies under STRICT-1. A mismatch in a
  running process is a fail-closed quarantine, and no peer can override the policy.
- The research fixture is not a trust root.
- The ruling also says: "If unchanged signed bytes cannot distinguish historical contexts or
  prevent cross-context replay … document the precise incompatibility and stop before changing the
  wire protocol."

This note answers that question. The implementation lives in two places:
- `verification/ed25519_strict/certified.py`: `WitnessClusterManifest`, `SeedServiceConfig`,
  `sign_config`, `verify_config`;
- `verification/ed25519_strict/policy_node.py`: the witness and seed wrappers.

Its tests are in `verification/test_ed25519_strict_certified.py` (class `ConfigCertificates`) and
`verification/test_ed25519_strict_policy_node.py` (classes `WitnessRouting`, `SeedRouting`,
`Startup`, and clusters `strict_genesis`, `legacy_cutover`, `seed_strict` and `seed_legacy`). The
measured results are in `../m3-int-04/`.

Labels:
- **Measured**: a named test or run.
- **Argued**: read from the runner's source, at the lines cited.
- **Open**.

## 1. What is certified, and by whom (built)

| Object | Fields | Signed by | Pinned by |
|---|---|---|---|
| WitnessClusterManifest (tag `WOVEN-M3/witness-cluster-manifest/v1\0`) | validator_id, generation, sig_policy, exactly 4 endpoint records (the runner's `WitnessEndpoint` fields plus `sig_policy`) | the configuration authority, verified under STRICT-1 | its digest, in the validator's trusted startup configuration |
| SeedServiceConfig (tag `WOVEN-M3/seed-service-config/v1\0`, a separate seed domain) | witness_id, generation, sig_policy, exactly 4 peer records (`pub`, `g`, plus `sig_policy`), the witness itself at its own generation | the same authority, under STRICT-1 | its digest, in the witness's trusted startup configuration |

The research authority is the deterministic fixture `RESEARCH_CONFIG_AUTHORITY_SEED`. It is labelled
**NOT A TRUST ROOT** in code and in its test, and no production configuration may pin it.

The runner's own records are unchanged:
- `WitnessEndpoint(**e)` would reject an unknown `sig_policy` key. The policy therefore lives in
  the certified record, and the node compares that record field by field with the cfg the runner
  is given.
- The peers file stays in the runner's `{pub, g}` form.

At startup the policy node refuses (exit status 3, before the runner starts) any of these:
- a manifest that is not the pinned one;
- endpoints that differ from the cfg's `witness_endpoints`;
- a mixed-policy cluster (`MIXED_POLICY`);
- a witness key that fails strict admission under STRICT-1 (`KEY_NOT_ADMITTED`);
- a seed config that differs from the peers file, the witness's own key or its generation.

In a running process, two mismatches are quarantined, and no later receipt or seed is accepted:
- an endpoint presented to `parse_witness_reply` that is not the manifest's record;
- a peers map presented to `verify_seed_answers` that is not the config's.

The reply's content never selects the policy. The `claimed_policy` mutation shows that a
peer-supplied override would be a breach.

## 2. Can the unchanged signed bytes tell contexts apart? (Argued)

The signed bodies are those of the runner, `sign_witness_receipt`, lines 1744-1774:

- **Protocol 2** (unanchored): `{v, w, k, h, seq, mr, lr, lv, d}`.
- **Protocol 3** (anchored, change 36): `{v, w, g, c, k, h, seq, mr, lr, lv, d, sd, ao, n}`.
- **Seed answers** are protocol-3 receipts with the seeding nonce `n`, checked by
  `verify_seed_answers` (lines 1804-1837).

| Context question | Protocol 3 receipts | Seed answers | Protocol 2 receipts |
|---|---|---|---|
| Which witness | `w`, with the pinned key | `w`, with the peer's pinned key | `w`, with the pinned key |
| Which witness generation | `g`, which must equal the pinned `anchor_generation` (`receipt_signed_body`, line 1775) | `g`, which must equal the peer's pinned `g` | **not in the bytes** |
| Which request | `k`, `h`, `seq`, the digest | the seeding nonce `n`, issued by the seeded witness, used once | `k`, `h`, `seq`, the digest |
| Which policy | not in the bytes: from the pinned record | not in the bytes: from the pinned config | not in the bytes: from the pinned record |

**Within the authorized scope, the bytes are sufficient.** That scope is one immutable manifest per
(validator_id, generation), and one immutable seed config per (witness_id, generation):
- The verifier selects the policy from the pinned record of the witness that signed. That record is
  unique per process.
- A receipt is checked when it arrives, by the validator's own witness client. Grepping the runner
  for receipt verification finds only `parse_witness_reply` (line 2046), reached only from
  `rpc_one` (line 2251). No receipt is stored and re-verified later: `_startup_reconstruct`
  re-verifies quorum certificates and the validator's own signed slots, never receipts. So there is
  no historical receipt verification to select a context for.
- **Replay across a policy change.** Only LEGACY-0 to STRICT-1 is allowed (monotone, decision 2).
  A receipt signed while a witness was pinned under LEGACY-0 and replayed after the change is
  verified under STRICT-1, and counts only if STRICT-1 accepts it. D_strict ⊂ D_legacy (owner
  ruling M3 strict), so acceptance never rests on the weaker, older policy. The reverse replay,
  into LEGACY-0, needs a downgrade, which is refused.
- **Seed answers** are bound to one seeding attempt by the nonce and to the peer's generation by
  `g`. An answer cannot be replayed into another seeding, another generation or another witness's
  seeding (Measured in the runner's own suite, `test_p5_witness_anchor.py`:
  `test_a_seed_from_two_witnesses_or_old_answers_is_refused` and
  `test_another_generation_key_or_witness_does_not_seed`).

**The precise incompatibility, outside that scope.** Protocol-2 receipts do not name a generation or
a policy. Suppose one witness key were pinned under LEGACY-0 in one manifest generation and under
STRICT-1 in a later one. Then a verifier asked to judge a historical protocol-2 receipt under the
policy of the context it was produced in cannot recover that context from the bytes.

No consumer of the runner does that today. It would arise only with one of these:
- historical receipt audit;
- a light client checking witness evidence after the fact;
- a live cutover of an unanchored (protocol-2) cluster that keeps its keys across the policy
  change. That is M3-CUT-08, on HOLD.

**Stop.** As the ruling directs, no wire change is made. Either of two closures would need the
owner's authorization:
- (i) a configuration rule that a witness key, once pinned under one policy, is never pinned under
  another without a new key or generation. This needs a manifest-history registry at the authority.
- (ii) a versioned receipt format that binds the generation (protocol 3 already does) or the policy.

Until then, a protocol-2 witness key's policy change is unsupported, and recorded as **Open**.

## 3. What this does not cover

- **Authority.** Who the production configuration authority is (M3-AUTH beyond research). The
  fixture is not it.
- **Key rotation.** Witness key rotation and manifest generation changes in a running process. The
  manifest is immutable per process, and a change means a restart with a new pinned digest.
- **M2 witness.** The Rust M2 witness (`kernel/woven-witness/`) signs receipts but verifies no
  Ed25519 signature, so it has no seed path to route.
