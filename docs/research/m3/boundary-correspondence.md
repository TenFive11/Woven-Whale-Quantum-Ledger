# M3-08: the specification model and the Rust boundary, clause by clause

Status: **research code, production NO-GO.** This document states the cryptographic assumptions of
the WOVEN-ED25519-STRICT-1 boundary (M3-07) and how each clause of the specification model
corresponds to the Rust code. Every claim carries one of the repository's labels: **Proved**,
**Model-checked**, **Measured**, **Argued**, **Assumed**, **Open**. Nothing here is Proved or
Model-checked.

Sources:
- the owner's ruling (`.claude/state.json`, decision "Phase 3 binding decisions", item 2);
- the normative policy, `docs/research/m3/strict-policy.md`;
- the specification model, `verification/ed25519_strict/spec.py` (a test oracle only);
- the boundary, `kernel/woven-kernel/src/strict/mod.rs`, with its direct tests in
  `kernel/woven-kernel/src/strict/tests.rs`.

Line numbers are those of the commit that adds this file.

## 1. What the boundary is

| Item | Where |
|---|---|
| Policy identifier `WOVEN-ED25519-STRICT-1`, version 1 | `strict/mod.rs:43-44`; `spec.py` `POLICY_ID`, `POLICY_VERSION` |
| `Policy` (one variant, no fallback) | `strict/mod.rs:49-59` |
| `Reason`: one variant per model reason code, in `spec.REASONS` order | `strict/mod.rs:64-133`; `spec.py:50-76` |
| `CLAUSES`: the model's evaluation order | `strict/mod.rs:138-155`; `spec.py` `CLAUSES` |
| Key admission `admit_public_key(bytes) -> Result<AdmittedKey, Reason>` | `strict/mod.rs:348-357` |
| Entry point `verify(policy, &AdmittedKey, TypedMessage<T>, sig) -> Result<Verified<T>, Reason>` | `strict/mod.rs:544-558` |
| Signature clauses of the production path (`check_signature`) | `strict/mod.rs:362-370` |
| All clauses in the model's order (the conformance path, `evaluate`) | `strict/mod.rs:315-327` |
| Text layer (`parse_hex_field`, `parse_key_hex`, `parse_signature_hex`) | `strict/mod.rs:377-398`; `spec.py:421-438` |
| Typed messages (`MessageType`, `DomainTag`, `TypedMessage`, `FRAME_PREFIX`) | `strict/mod.rs:403-505` |
| `Verified<T>` (private fields: only the boundary constructs it) | `strict/mod.rs:509-540` |
| Cache key and `VerificationCache`, `verify_cached` | `strict/mod.rs:562-631` |
| Byte-level conformance entry points (tests and `woven-strict-diff` only) | `strict/mod.rs:639-663` |

`verify` takes a typed message, never raw bytes. The byte-level entry points in `conformance`
return no `Verified` token, and the no-bypass scan (section 5) allows them only in the conformance
binary and the `tests/strict_*.rs` files.

## 2. Cryptographic and implementation assumptions

| # | Assumption | Label | What rests on it |
|---|---|---|---|
| C1 | SHA-512 is collision resistant and behaves as a random function for `k = SHA-512(R_enc ‖ A_enc ‖ m) mod L` | **Assumed** | unforgeability; the cache key's binding (a SHA-512 commitment to the length-prefixed tuple); that no valid signature with S = 0 or S = L - 1 exists for an admitted A and R (strict-policy.md section 2) |
| C2 | Discrete logarithms in the prime-order subgroup of edwards25519 are hard, so Ed25519 with this predicate is existentially unforgeable under chosen-message attack | **Assumed** | that `Ok(Verified<T>)` means the key holder signed the typed bytes |
| C3 | ed25519-dalek 3.0.0 `VerifyingKey::verify_strict` computes the cofactorless check `R_enc == compress([S]B - [k]A)` with `k` over the bytes given (`verifying.rs:367-391`, `RCompute` `:520-565`) | **Assumed** (source read by the M3 scouts, not proved) | clause 16 |
| C4 | curve25519-dalek 5.0.0 on the **serial** backend computes `CompressedEdwardsY::decompress`, `EdwardsPoint::compress`, `IsIdentity::is_identity`, `EdwardsPoint::is_torsion_free` (`[L]P = O`), `Scalar::from_canonical_bytes` and the double-scalar multiplication correctly | **Assumed** | clauses 3 to 16 |
| C5 | The build selects the serial backend, never AVX-512 or native-CPU code (SEC-EX-2026-001; RUSTSEC-2026-0620 affects the AVX-512 backend of 5.0.0) | **Measured** for the builds in section 6 (`check_backend.py`, `backend_policy.rs`); **Assumed** for any other build | C4 |
| C6 | The Rust compiler, `core` and `std` (slices, `HashSet`, `u8::is_ascii_hexdigit`) behave as documented | **Assumed** | every clause |
| C7 | Every first-party crate root is `#![forbid(unsafe_code)]`, so private fields cannot be forged (`Verified<T>`, `AdmittedKey`) | **Measured** (`tests/strict_no_bypass.rs` `every_crate_root_forbids_unsafe`; `woven-witness/tests/policy.rs`) + **Argued** (the type-system consequence) | that `Verified<T>` exists only after the boundary accepted |

## 3. Clause correspondence

First-party code splits, slices and compares bytes, and calls library functions. It writes no
field or point arithmetic: no addition, doubling, multiplication, square root, decompression or
scalar reduction (contract constraint "no custom production elliptic-curve arithmetic").

| # | `spec.py` clause | Rust (`strict/mod.rs`) | Library call or byte operation | Direct tests (`strict/tests.rs`) | Planted fault | Label |
|---:|---|---|---|---|---|---|
| 1 | `clause_key_length` `:287` | `key_length` `:243-248`, marker `:244` | `len() != 32` | `key_length_clause` `:117` | `length` | **Measured** |
| 2 | `clause_sig_length` `:291` | `sig_length` `:251-256`, `:252` | `len() != 64`; split at 32 (`:259-265`) | `sig_length_clause` `:133` | `length` | **Measured** |
| 3, 7 | `clause_a_y_range`, `clause_r_y_range` `:295`, `:311` | `decode_point` `:231` via `y_out_of_range` `:212-220` | the 255-bit y field (bit 255 cleared) compared with the little-endian encoding of p, most significant byte first | `y_range_clause_for_a_and_r` `:151` (all 38 encodings y = p..p+18, both signs, A and R), `y_range_is_decided_before_decoding` `:171` | `canonicality` | **Measured** |
| 4, 8 | `clause_a_on_curve`, `clause_r_on_curve` `:299`, `:315` | `decode_point` `:232-234` | `CompressedEdwardsY(enc).decompress()` | `not_on_curve_clause` `:202` | (none: no other way to obtain a point) | **Measured** |
| 5, 9 | `clause_a_negative_zero`, `clause_r_negative_zero` `:303`, `:319` | `decode_point` `:235` via `negative_zero` `:223-226` | sign bit set and y field equal to the encoding of 1 or p - 1 | `negative_zero_clause_for_a_and_r` `:220`, `negative_zero_encodings_are_exactly_the_x_zero_points` `:239` | `negative_zero` | **Measured**; that x = 0 iff y = ±1 is **Argued** (curve equation: x = 0 gives y² = 1), and the library decodes both to the x = 0 points (**Measured**, `:239`) |
| 6, 10 | `clause_a_reencoding`, `clause_r_reencoding` `:307`, `:323` | `decode_point` `:236` | `point.compress().to_bytes() != enc` | `reencoding_clause_backs_up_the_range_clause` `:185` | `canonicality` (with clause 3) | **Measured**; never fires first, as in the model (strict-policy.md section 3) |
| 11 | `clause_s_range` `:327` | `s_range` `:268-272`, `:270` | `Scalar::from_canonical_bytes` (`Some` iff bit 255 clear and value < L) | `s_range_clause` `:251` (L, L+1, L+200, 2^255, 2^256-1, S + L; 0 and L - 1 reach the equation) | `scalar_bound` | **Measured** |
| 12 | `clause_a_not_identity` `:332` | `a_not_identity` `:275-278`, `:276` | `IsIdentity::is_identity` | `a_identity_clause` `:285` (incl. the message-independent forgery under A = O) | `a_identity` | **Measured** |
| 13 | `clause_r_not_identity` `:338` | `r_not_identity` `:281-284`, `:282` | `IsIdentity::is_identity` | `r_identity_clause` `:301` | `r_identity` | **Measured** |
| 14 | `clause_a_prime_order` `:344` | `a_prime_order` `:287-290`, `:288` | `EdwardsPoint::is_torsion_free` | `a_subgroup_clause` `:315` (T1 to T7, small and mixed), `a_subgroup_clause_rejects_a_mixed_order_key_that_verify_strict_accepts` `:330` | `a_subgroup` | **Measured** |
| 15 | `clause_r_prime_order` `:351` | `r_prime_order` `:294-297`, `:295` | `EdwardsPoint::is_torsion_free` | `r_subgroup_clause` `:360` (on the clause itself), `r_subgroup_clause_is_reported_before_the_equation` `:374`, `r_subgroup_clause_sees_what_verify_strict_does_not` `:389` | `r_subgroup` | **Measured** at the clause and at the reason; masked at the verdict (section 4) |
| 16 | `clause_equation` `:357` with `challenge` `:177` | `equation` `:302-306`, `:304` | `VerifyingKey::from_bytes(A_enc)` (`:310-312`), `Signature::from_bytes`, `verify_strict(msg, sig)` | `equation_clause` `:403` | `equation` | **Measured** |
| text | `parse_hex_field`, `verify_spec_text` `:421`, `:431` | `parse_hex_field` `:377-389`; `conformance::evaluate_text` | exactly `2n` bytes of `[0-9a-fA-F]`; non-UTF-8 text is malformed | `hex_fields` `:424` | (none) | **Measured** (corpus `hex_admitted`, `malformed_hex`) |

Order. `evaluate` (`:315-327`) runs the clauses exactly in `spec.CLAUSES` order, so the first
failing clause, and with it the reason, is the model's (**Measured**: 3028 of 3028, section 6).
The production path splits the clauses: `admit_public_key` runs 1, 3 to 6, 12 and 14 once per key
(strict-policy.md section 8 allows caching key admission); `check_signature` runs 2, 7 to 11, 13, 15
and 16 per signature. The verdict is the conjunction of the same clauses, so it is the model's
(**Argued**; **Measured** on 3028 vectors). The reason can differ only when a key clause and an
earlier-ordered signature clause both fail. No corpus vector does that (counted from the corpus's
`violations` field: 0 vectors), and `tests/strict_corpus.rs` checks that the production reason is
always one of the vector's failing clauses (**Measured**).

Redundancy with the library. `verify_strict` repeats checks the boundary has already made: S < L
(`check_scalar`, valid while ed25519-dalek's `legacy_compatibility` feature is off: guarded by
`features_match_record`), R decoding and small order of A and R. None of these is relied on: every
clause has its own call (the planted faults in section 6 remove each one and are caught).

## 4. Where the corpus cannot see a clause, and the direct tests that can

strict-policy.md section 9 states that, under the cofactorless equation, the corpus masks three
guards at the verdict: canonicality, negative zero and the R subgroup. At this boundary:

- **R subgroup.** With `[L]A = O` and `[S]B = R + [k]A`, R lies in the prime-order subgroup
  (**Argued**). So with clause 15 removed, `verify_strict` still rejects every mixed-order R
  vector, at `EQUATION`. The direct tests call `r_prime_order` on T1 to T7 and on `[13]B + T_i`,
  check that the reason precedes the equation, and include an R with an order-8 component that is
  not of small order, which `verify_strict`'s own R check passes. The planted fault is caught by
  all three tests at `R_NOT_PRIME_ORDER`, and the conformance corpus run fails at the reason
  `R_NOT_PRIME_ORDER` too. The production-path corpus run does **not** fail under this fault,
  because it checks verdicts and accepts any failing clause: that is the masking, as stated.
- **Canonicality and negative zero.** Every non-canonical encoding that decodes is the identity,
  small order or mixed order (strict-policy.md section 9, **Measured** over all 40). With clauses
  3, 6 (or 5) removed, clauses 12 and 14 still reject, at another reason. The direct tests check
  the clauses on all 38 y >= p encodings and both negative-zero encodings, for A and R, at their
  reasons; the planted faults are caught there and in the conformance corpus run.

## 5. Mandatory: the no-bypass check

| Mechanism | Where | Label |
|---|---|---|
| Lexical scan of every first-party `.rs` file under `kernel/` (comments and literals removed, raw identifiers read): no verification identifier (`verify` other than `strict::verify`, `verify_strict`, prehashed, batch and stream variants, `Verifier`, `DigestVerifier`, `StreamVerifier`, `VerifyingKey`, ring's `UnparsedPublicKey`, `VerificationAlgorithm`), no `curve25519_dalek`, no `ed25519_dalek` outside `crypto.rs` (signing), no `ring::signature`, no `conformance` outside the conformance binary and `tests/strict_*.rs`, no `#[path]`, outside `woven-kernel/src/strict/` | `kernel/woven-kernel/tests/strict_no_bypass.rs` `no_verification_api_outside_the_boundary` | **Measured** (0 findings) |
| Negative controls: 13 planted forms in memory, 11 benign forms that must not be flagged, per-file allowances, and four bypasses planted in a copy of the tree (each caught, the unplanted copy clean) | same file | **Measured** |
| Only `woven-kernel` depends on ed25519-dalek; only ed25519-dalek and `woven-kernel` depend on curve25519-dalek (`cargo tree -i`, normal and build edges, all targets) | `only_the_boundary_crate_depends_on_the_verification_libraries` | **Measured** |
| `Verified<T>` and `AdmittedKey` have private fields | `strict/mod.rs:335-338`, `:509-513` | **Argued** (with C7) |

Named exclusion: TLS certificate and handshake verification in `woven-witness` (rustls 0.23.46,
webpki, ring 0.17.14, whose provider also lists Ed25519 for certificates) is separate from
application-level verification by the owner's ruling and is not routed through the boundary.

Inventory (M3-01, confirmed by the critics): first-party Rust signs and never verified before this
boundary. So the boundary has no application consumer yet; it is the module future verification
must use (M3-AUTH, the anchored SEED path, vote and QC checks). The lexical scan is a heuristic: it
does not see identifiers built by macros (no first-party macro builds any), and it is not a proof.

## 6. What is Measured

All on this container: x86_64, rustc 1.97.0, curve25519-dalek 5.0.0 serial backend, CPython 3.13.18,
OpenSSL 3.0.13 for the runner's libcrypto arm. Logs: `docs/research/probes/m3-boundary/`.

| Measurement | Result |
|---|---|
| `verification/test_ed25519_strict_rust.py`: 3028 corpus vectors through `woven-strict-diff` (conformance path) | verdict and reason equal to the model on 3028 of 3028; 0 disagreements; reason codes and clause order identical to `spec.py` |
| Same test, supported domain D_strict within D_legacy | each loaded legacy arm (`runner_python`, `runner_libcrypto`) accepts all 2206 vectors the boundary accepts; every recorded divergence (`divergences.json`, 37 and 49 pairs per arm, text layer included) is rejected at its recorded strict reason |
| `kernel/woven-kernel/tests/strict_corpus.rs` (inside `cargo test`) | conformance path: 3028 of 3028 equal; production path (admission, then `verify`'s clauses): verdict equal on 3028, reason among the vector's failing clauses |
| Planted faults, `kernel/mutants/run_strict_faults.py` | 10 of 10 caught at their intended reason by the direct tests; the corpus also fails at the intended reason for the nine byte-level faults; the cache fault has no corpus row |
| Direct per-clause tests | 26 lib tests |
| No-bypass scan | 0 findings; every negative control caught |

The differential is three-way on the supported domain: model, Rust boundary and pinned reference
agree on every vector the boundary accepts. Outside it, the boundary rejects exactly what the model
rejects, and the legacy arms' extra acceptances are the recorded, intentional divergences. No
unexpected semantic divergence was found.

## 7. What is Argued

- The production path's verdict equals the conformance path's (the same clauses, split between
  admission and signature checks).
- R-subgroup redundancy at the verdict under the cofactorless equation (strict-policy.md section 9).
- x = 0 iff y = ±1, so the byte-level negative-zero test is the model's clause.
- `Verified<T>` cannot be built outside the boundary (private fields, no `unsafe`).
- The typed framing is unambiguous: the type tag holds no `/`, the version ends at a 0x00 byte, the
  domain is length-prefixed, and no frame starts with `{`, so no untagged JSON body equals one
  (`strict/mod.rs:426-505`; **Measured** on the shifted-boundary cases of
  `typed_messages_bind_type_version_and_domain`).
- The cache key is unambiguous (length-prefixed fields starting with the policy identifier) and
  binds the policy (C1).

## 8. What is not covered

- **Constant time and side channels.** Nothing is claimed. `is_torsion_free` and `verify_strict`'s
  double-scalar multiplication are variable-time; every input is public.
- **Typed-protocol rows that need M3-AUTH**: context substitution between real message types,
  duplicate roster keys or QC members, cross-context proof hashes, stale generation or nonce,
  authorization and roster membership (03_M3's table; strict-policy.md section 11). Signature
  validity is not admission. O14 (validator-authenticated witness ADVANCE) stays open: it is M3-AUTH.
- **No consumer.** No first-party Rust code verifies a signature yet, so nothing in the witness or
  the parity kernel is protected by the boundary today; the boundary is the mandatory route for the
  code that will.
- **The signed format of new message types** is research framing (`WOVEN-SIG/<TYPE>/v<n>`, 0x00,
  domain length, domain, body), not frozen: M4 to M6 own it. The policy identifier is deliberately
  not in the signed bytes (it is in the cache key and every `verify` call), which differs from the
  boundary scout's proposal of a `WOVEN-ED25519-STRICT-1/...` prefix.
- **Other builds**: the simd, AVX-512 and fiat backends, other targets, curve25519-dalek 5.1.0
  (not admitted), Python 3.12, and hosted CI (not observed).
- **Inputs beyond the corpus and the direct tests**: no fuzzing. A finite corpus is Measured, not a
  proof (03_M3 section 7).
- **Provider failure and configuration rows**: there is one policy and no fallback by construction
  (`Policy` has one variant); a fail-closed start of a deployment is not built.

## 9. Reproduce

From a temporary directory, never with `-O`; cargo from `kernel/` (so `.cargo/config.toml` applies):

```
cd kernel && cargo test --locked -p woven-kernel          # strict lib tests, strict_corpus, strict_no_bypass
python3 -I <repo>/verification/test_ed25519_strict_rust.py
python3 -I <repo>/kernel/mutants/test_run_strict_faults.py
python3 -I <repo>/kernel/mutants/run_strict_faults.py <repo> "$(mktemp -d)"
```
