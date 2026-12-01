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

Line numbers are those of commit `939ab5d`, after the three fix waves for the independent security
review (`.superpowers/sdd/2026-11-30-phase3/m3-07-review.md`, findings I-1 to I-3 and m-1 to m-4)
and its re-reviews (`m3-07-fix-rereview.md`: N-1 and the remainders of m-3 and I-3;
`m3-07-fix2-rereview.md`: N-2, the m-3 residual inside `strict/`, the position of `forbid`).

## 1. What the boundary is

| Item | Where |
|---|---|
| Policy identifier `WOVEN-ED25519-STRICT-1`, version 1 | `strict/mod.rs:43-44`; `spec.py` `POLICY_ID`, `POLICY_VERSION` |
| `Policy` (one variant, no fallback) | `strict/mod.rs:49-59` |
| `Reason`: one variant per model reason code, in `spec.REASONS` order (`Reason::ALL`), plus the API-level `PolicyMismatch`, which is not a predicate reason | `strict/mod.rs:64-137`; `spec.py:50-76` |
| `CLAUSES`: the model's evaluation order | `strict/mod.rs:142-159`; `spec.py` `CLAUSES` |
| Key admission `admit_public_key(bytes) -> Result<AdmittedKey, Reason>`; the key records the admitting policy | `strict/mod.rs:360-390` |
| Policy binding of an admitted key (`key_policy`, review m-2) | `strict/mod.rs:688-691` |
| Entry point `verify(policy, &AdmittedKey, TypedMessage<T>, sig) -> Result<Verified<T>, Reason>` | `strict/mod.rs:694-709` |
| Signature clauses of the production path (`check_signature`) | `strict/mod.rs:395-403` |
| All clauses in the model's order (the conformance path, `evaluate`) | `strict/mod.rs:339-351` |
| Text layer (`parse_hex_field`, `parse_key_hex`, `parse_signature_hex`) | `strict/mod.rs:410-431`; `spec.py:421-438` |
| Typed messages: the sealed `MessageType` (`:458-471`), the registry `message_types!` with its const assertion (`registry_is_valid`, `type_tag_is_valid`; `:489-555`), `DomainTag`, `TypedMessage`, `FRAME_PREFIX` | `strict/mod.rs:435-649` |
| `Verified<T>` (private fields: only the boundary constructs it) | `strict/mod.rs:653-685` |
| Cache key and `VerificationCache`, `verify_cached` | `strict/mod.rs:713-784` |
| Byte-level conformance entry points (tests and `woven-strict-diff` only) | `strict/mod.rs:791-815` |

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
| C7 | No first-party code can forge the private fields of `Verified<T>` or `AdmittedKey`: every non-test target root of every workspace package carries `#![forbid(unsafe_code)]` (compiler-enforced), and no first-party `.rs` file holds the `unsafe` keyword (lexical; this covers the test and bench roots, which cannot all carry the attribute: `woven-diff/tests/cli.rs` is hash-frozen) | **Measured** (`tests/strict_no_bypass.rs` `workspace_is_pinned_and_every_target_root_is_scanned_safe_rust`, which takes the packages and every target root from `cargo metadata` and pins the workspace to three reviewed packages; `scan_source`'s `unsafe` rule; probe B of the re-review, a new member forging `Verified<T>` with `ptr::read`, is a negative control) + **Argued** (the type-system consequence). Not covered: `unsafe` in crates.io dependencies (git, path-outside and `[patch]`/`[replace]` routes are findings since fix-2 N-2) | that `Verified<T>` exists only after the boundary accepted |

## 3. Clause correspondence

First-party code splits, slices and compares bytes, and calls library functions. It writes no
field or point arithmetic: no addition, doubling, multiplication, square root, decompression or
scalar reduction (contract constraint "no custom production elliptic-curve arithmetic").

| # | `spec.py` clause | Rust (`strict/mod.rs`) | Library call or byte operation | Direct tests (`strict/tests.rs`) | Planted fault | Label |
|---:|---|---|---|---|---|---|
| 1 | `clause_key_length` `:287` | `key_length` `:267-272`, marker `:268` | `len() != 32` | `key_length_clause` `:117` | `key_length` | **Measured** |
| 2 | `clause_sig_length` `:291` | `sig_length` `:275-280`, `:276` | `len() != 64`; split at 32 (`:283-289`) | `sig_length_clause` `:133` | `sig_length` | **Measured** |
| 3, 7 | `clause_a_y_range`, `clause_r_y_range` `:295`, `:311` | `y_range_clause` `:233-235`, `:234`, via `y_out_of_range` `:216-224` | the 255-bit y field (bit 255 cleared) compared with the little-endian encoding of p, most significant byte first | `y_range_clause_for_a_and_r` `:151` (all 38 encodings y = p..p+18, both signs, A and R), `y_range_is_decided_before_decoding` `:171` | `y_range`; `canonicality` (with 6/10) | **Measured** |
| 4, 8 | `clause_a_on_curve`, `clause_r_on_curve` `:299`, `:315` | `on_curve_clause` `:238-241`, `:240` | `CompressedEdwardsY(enc).decompress()` | `not_on_curve_clause` `:202`, `on_curve_clause_alone` `:220` | `on_curve` (a decoder that never fails: an undecodable encoding becomes the identity) | **Measured** |
| 5, 9 | `clause_a_negative_zero`, `clause_r_negative_zero` `:303`, `:319` | `negative_zero_clause` `:244-246`, `:245`, via `negative_zero` `:227-230` | sign bit set and y field equal to the encoding of 1 or p - 1 | `negative_zero_clause_for_a_and_r` `:261`, `negative_zero_encodings_are_exactly_the_x_zero_points` `:280` | `negative_zero` | **Measured**; that x = 0 iff y = ±1 is **Argued** (curve equation: x = 0 gives y² = 1), and the library decodes both to the x = 0 points (**Measured**, `:280`) |
| 6, 10 | `clause_a_reencoding`, `clause_r_reencoding` `:307`, `:323` | `reencoding_clause` `:251-253`, `:252` | `point.compress().to_bytes() != enc` | `reencoding_clause_alone` `:238` (the clause called on a decoded point and a non-canonical encoding), `reencoding_clause_backs_up_the_range_clause` `:185` | `reencoding` (alone); `canonicality` (with 3/7) | **Measured** at the clause; **Argued** unreachable through the decoder once 3 and 5 hold (decompress returns the x of the requested sign whenever x != 0, and compress reproduces y < p and that sign), so it never fires first, as in the model; the `reencoding` fault's corpus run passes (**Measured**, consistent) |
| 11 | `clause_s_range` `:327` | `s_range` `:292-296`, `:294` | `Scalar::from_canonical_bytes` (`Some` iff bit 255 clear and value < L) | `s_range_clause` `:292` (L, L+1, L+200, 2^255, 2^256-1, S + L; 0 and L - 1 reach the equation) | `scalar_bound` | **Measured** |
| 12 | `clause_a_not_identity` `:332` | `a_not_identity` `:299-302`, `:300` | `IsIdentity::is_identity` | `a_identity_clause` `:326` (incl. the message-independent forgery under A = O) | `a_identity` | **Measured** |
| 13 | `clause_r_not_identity` `:338` | `r_not_identity` `:305-308`, `:306` | `IsIdentity::is_identity` | `r_identity_clause` `:342` | `r_identity` | **Measured** |
| 14 | `clause_a_prime_order` `:344` | `a_prime_order` `:311-314`, `:312` | `EdwardsPoint::is_torsion_free` | `a_subgroup_clause` `:356` (T1 to T7, small and mixed), `a_subgroup_clause_rejects_a_mixed_order_key_that_verify_strict_accepts` `:371` | `a_subgroup` | **Measured** |
| 15 | `clause_r_prime_order` `:351` | `r_prime_order` `:318-321`, `:319` | `EdwardsPoint::is_torsion_free` | `r_subgroup_clause` `:401` (on the clause itself), `r_subgroup_clause_is_reported_before_the_equation` `:415`, `r_subgroup_clause_sees_what_verify_strict_does_not` `:430` | `r_subgroup` | **Measured** at the clause and at the reason; masked at the verdict (section 4) |
| 16 | `clause_equation` `:357` with `challenge` `:177` | `equation` `:326-330`, `:328` | `VerifyingKey::from_bytes(A_enc)` (`:334-336`), `Signature::from_bytes`, `verify_strict(msg, sig)` | `equation_clause` `:444` | `equation` | **Measured** |
| text | `parse_hex_field`, `verify_spec_text` `:421`, `:431` | `parse_hex_field` `:410-422`; `conformance::evaluate_text` | exactly `2n` bytes of `[0-9a-fA-F]`; non-UTF-8 text is malformed | `hex_fields` `:465` | (none) | **Measured** (corpus `hex_admitted`, `malformed_hex`) |

The encoding clauses (3 to 10) are one decoder shared by A and R (`decode_point` `:256-262`), as in
the model's `decode_strict`, so each encoding fault removes its clause for both points; the direct
tests check both sides. Every other fault removes exactly one clause. Two API-level guards have
faults too: the cache key's policy binding (`cache_policy_binding`) and the policy binding of an
admitted key (`key_policy_binding`, `POLICY_MISMATCH`, `verify_rejects_a_key_admitted_under_another_policy`
`tests.rs:612`).

Order. `evaluate` (`:315-327`) runs the clauses exactly in `spec.CLAUSES` order, so the first
failing clause, and with it the reason, is the model's (**Measured**: 3028 of 3028, section 6).
The production path splits the clauses: `admit_public_key` runs 1, 3 to 6, 12 and 14 once per key
(strict-policy.md section 8 allows caching key admission); `check_signature` runs 2, 7 to 11, 13, 15
and 16 per signature. The verdict is the conjunction of the same clauses, so it is the model's
(**Argued**; **Measured** on 3028 vectors). The reason can differ only when a key clause and an
earlier-ordered signature clause both fail. No corpus vector does that (counted from the corpus's
`violations` field: 0 vectors). `tests/strict_corpus.rs` and, since the review's m-4,
`verification/test_ed25519_strict_rust.py` (`woven-strict-diff --production`) check that the
production reason is always one of the vector's failing clauses; on the corpus it is the model's
first reason on 3028 of 3028 (**Measured**).

Redundancy with the library. `verify_strict` repeats checks the boundary has already made: S < L
(`check_scalar`, valid while ed25519-dalek's `legacy_compatibility` feature is off: guarded by
`features_match_record`), R decoding and small order of A and R. None of these is relied on: every
clause has its own call, and the planted faults in section 6 remove each clause's call and are
caught (re-encoding, unreachable through the decoder, by its direct test only).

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
  3 and 6 (or 5) removed, clauses 12 and 14 still reject, at another reason. The direct tests check
  the clauses on all 38 y >= p encodings and both negative-zero encodings, for A and R, at their
  reasons; the planted faults are caught there and in the conformance corpus run.

## 5. Mandatory: the no-bypass check

| Mechanism | Where | Label |
|---|---|---|
| Lexical scan of every `.rs` file under `kernel/` (`target/` excluded, hidden directories included; comments and string, byte-string, raw-string and char literals removed; raw identifiers read). Outside `woven-kernel/src/strict/` it flags: a verification identifier (`verify` other than `strict::verify`, `verify_strict`, prehashed, batch and stream variants, `Verifier`, `DigestVerifier`, `StreamVerifier`, `VerifyingKey`, ring's `UnparsedPublicKey`, `VerificationAlgorithm`); `curve25519_dalek`; `ed25519_dalek` outside `crypto.rs` (signing); `ring::signature`; `conformance` outside the conformance binary and `tests/strict_*.rs`; `#[path]`; `include!`, `include_str!` and `include_bytes!` (one allowed use: `include_str!` of `Cargo.lock` in `woven-witness/src/buildinfo.rs`); and, outside `woven-witness/src/tls.rs`, raw verification through rustls and its webpki/ring algorithms (`verify_signature`, `SignatureVerificationAlgorithm`, `signature_verification_algorithms`, `WebPkiSupportedAlgorithms`, `verify_tls12_signature`, `verify_tls13_signature`, `ED25519`, `alg_id`, `webpki`) and certificate verifiers (`WebPki{Client,Server}Verifier`, `{Client,Server}CertVerifier`, `danger`) | `kernel/woven-kernel/tests/strict_no_bypass.rs` `no_verification_api_outside_the_boundary` (`:366`), `scan_source` (`:267`) | **Measured** (0 findings) |
| Any file that is not `.rs` in a crate's `src/`, `tests/`, `benches/` or `examples/` is a finding (it could be `include!`d, and the scan does not read it as Rust) | `scan_tree` (`:346`) | **Measured** (0 findings) |
| The crate and file model comes from `cargo metadata` (re-review N-1): the path packages and workspace members are pinned to `woven-diff`, `woven-kernel`, `woven-witness`; every target root of every path package (libraries, binaries, tests, benches, examples, build scripts) must be a `.rs` file under `kernel/`, outside `target/`, that the scan reads; every non-test target root must carry `#![forbid(unsafe_code)]` among its leading crate attributes (fix-2 Minor: not in a nested module, a macro or after an item); the `unsafe` keyword is a finding in every first-party file, the boundary included. Sources (fix-2 N-2): every package outside the workspace, in `cargo metadata` and in `Cargo.lock`, must come from `registry+https://github.com/rust-lang/crates.io-index` (git, other or local registries fail); no `[patch]` or `[replace]` in any `Cargo.toml` under `kernel/`, in `.cargo/config(.toml)` of `kernel/` or any ancestor, or in `CARGO_HOME`; woven-kernel's dependents, by any edge in the resolved graph, are exactly `woven-diff` and `woven-witness` | `workspace_findings` (`:739`), `manifest_findings` (`:637`), `lock_findings` (`:667`), `workspace_is_pinned_and_every_target_root_is_scanned_safe_rust` (`:826`), `forbids_unsafe` (`:690`) | **Measured** (0 findings) |
| Negative controls: 27 planted forms in memory (the review's two probes and an `unsafe` block and impl among them), 11 benign forms that must not be flagged, per-file allowances (signer, conformance, TLS file, `buildinfo.rs`), seven bypasses planted in a copy of the source tree (four direct uses, the review's rustls algorithm-table verifier in `server.rs`, the review's `include!("sigcheck.inc")` in `handler.rs`, a `.rs` file in a hidden directory); in a full copy of the workspace, the re-review's probe A (a new member whose `[lib] path` is `code/lib.txt`, verifying Ed25519 through rustls), probe B (a new member without `forbid(unsafe_code)` that forges `Verified<T>` with `ptr::read`) and a forbid-less binary added to a pinned member; the fix-2 re-review's probe (a local git crate minting `Verified<T>` with `unsafe`, unified with woven-kernel through `[patch."file://..."]`), a path dependency outside the workspace holding `unsafe`, `[replace]` in the workspace manifest and `[patch.crates-io]` in a cargo config; five misplaced `forbid` forms; and four hand-written `MessageType`/`Sealed` implementations inside `strict/` (including the fix-2 re-review's `HandDup`). Each caught, the unplanted copies clean | same file, `:421-566`, `:863-1005` | **Measured** |
| Only `woven-kernel` depends on ed25519-dalek; only ed25519-dalek and `woven-kernel` depend on curve25519-dalek; ring's only direct dependents are rustls and rustls-webpki, rustls-webpki's only rustls, and rustls's only `woven-witness` (`cargo tree -i`, normal and build edges, all targets) | `only_the_boundary_crate_depends_on_the_verification_libraries` (`:414`), `ring_and_webpki_are_reached_only_through_rustls` (`:405`) | **Measured** |
| Every (`TYPE_TAG`, `VERSION`) is unique: `MessageType` is sealed (a private supertrait), every implementation is generated by the `message_types!` registry, and a const assertion over `MESSAGE_TYPES` fails the build on a duplicate or a malformed tag (re-review m-3; planted-duplicate RED in `702ca8b`). Outside `strict/` this is compiler-enforced (the alias and line-break probes are `compile_fail,E0277` doctests; naming `sealed` elsewhere is E0603). Inside `strict/`, where `sealed` can be named, the scan allows the identifier `Sealed` exactly three times, all in `mod.rs`, with the registry's `impl sealed::Sealed for $name` present (fix-2 residual; lexical) | `strict/mod.rs:435-555`; `sealed_findings` (`tests/strict_no_bypass.rs:241`); `tests/strict_message_types.rs`; `strict/tests.rs` `registry_pairs_are_unique_and_tags_valid` | **Measured** (build and doctests) |
| `Verified<T>` and `AdmittedKey` have private fields | `strict/mod.rs:360-364`, `:653-657` | **Argued** (with C7) |

TLS exclusion, as enforced: TLS certificate and handshake verification (rustls 0.23.46, webpki,
ring 0.17.14, whose provider also lists Ed25519 for certificates) is separate from
application-level verification by the owner's ruling and is not routed through the boundary. The
scan allows the TLS and raw-algorithm identifiers above in `woven-witness/src/tls.rs` only. It does
not, and cannot lexically, stop `tls.rs` itself from calling those APIs for a non-TLS purpose; that
file is under review like any other. The scan does not ban the `rustls::crypto::ring` provider path
as such, because `server.rs` hashes the pin through it and the test clients build TLS configs with
it; only the verification identifiers reachable from it are restricted.

Inventory (M3-01, confirmed by the critics): first-party Rust signs and never verified before this
boundary. So the boundary has no application consumer yet; it is the module future verification
must use (M3-AUTH, the anchored SEED path, vote and QC checks).

Remaining blind spots of the scan (it is a heuristic, not a proof):
- identifiers built by macros: no first-party macro builds any, but the scan does not prove it;
- procedural and declarative macros of dependencies, which can expand to any code at a call site
  whose own tokens look harmless (no first-party code invokes a dependency macro that verifies);
- code a dependency's build script generates inside that dependency, and any dependency API that
  verifies under a name not in the lists (the lists cover dalek, ring, webpki and rustls as
  locked; a new dependency needs its own entries);
- a first-party `build.rs` that writes code is caught only where that code is pulled in
  (`include!` is a finding); a build script's own behaviour is not checked;
- crates.io dependencies themselves (their own `unsafe`, macros and build scripts): a dependency
  from any other source, or overridden by `[patch]`/`[replace]`, is a finding (fix-2 N-2), and
  nothing but `woven-diff` and `woven-witness` may depend on woven-kernel;
- first-party code outside `kernel/`;
- a reviewed change to the pinned package list itself: adding a member is caught, but once the
  list is updated the new member is held only by the rules above.
The review's two working bypasses (I-1, I-2) and the re-review's two (N-1: a member with a non-.rs
root, a member forging `Verified<T>` with `unsafe`) are negative controls and caught.

## 6. What is Measured

All on this container: x86_64, rustc 1.97.0, curve25519-dalek 5.0.0 serial backend, CPython 3.13.18,
OpenSSL 3.0.13 for the runner's libcrypto arm. Logs: `docs/research/probes/m3-boundary/`.

| Measurement | Result |
|---|---|
| `verification/test_ed25519_strict_rust.py`: 3028 corpus vectors through `woven-strict-diff`, conformance path and (`--production`) production path | conformance: verdict and reason equal to the model on 3028 of 3028; production: verdict equal on 3028, reason among the failing clauses and equal to the model's first reason on 3028; 0 disagreements; reason codes and clause order identical to `spec.py` |
| Same test, supported domain D_strict within D_legacy | each loaded legacy arm (`runner_python`, `runner_libcrypto`) accepts all 2206 vectors the boundary accepts; every recorded divergence (`divergences.json`, 37 and 49 pairs per arm, text layer included) is rejected at its recorded strict reason |
| `kernel/woven-kernel/tests/strict_corpus.rs` (inside `cargo test`) | conformance path: 3028 of 3028 equal; production path (admission, then `verify`'s clauses): verdict equal on 3028, reason among the vector's failing clauses |
| Planted faults, `kernel/mutants/run_strict_faults.py` | 15 of 15 caught at their intended reason by the direct tests; the corpus also fails at the intended reason for the twelve faults with a corpus row; the `reencoding` (alone), cache-policy and key-policy faults have none, and their corpus runs pass |
| Direct per-clause and API tests | 30 lib tests, 2 `compile_fail` doctests |
| No-bypass scan, workspace model and message-type registry | 0 findings; every negative control caught; the registry's const assertion holds |

The differential is three-way on the supported domain: model, Rust boundary and pinned reference
agree on every vector the boundary accepts. Outside it, the boundary rejects exactly what the model
rejects, and the legacy arms' extra acceptances are the recorded, intentional divergences. No
unexpected semantic divergence was found.

## 7. What is Argued

- The production path's verdict equals the conformance path's (the same clauses, split between
  admission and signature checks).
- R-subgroup redundancy at the verdict under the cofactorless equation (strict-policy.md section 9).
- x = 0 iff y = ±1, so the byte-level negative-zero test is the model's clause.
- `Verified<T>` cannot be built outside the boundary (private fields; no `unsafe` in first-party code, C7).
- The typed framing is unambiguous: the type tag holds no `/`, the version ends at a 0x00 byte, the
  domain is length-prefixed, and no frame starts with `{`, so no untagged JSON body equals one
  (`strict/mod.rs:575-649`; **Measured** on the shifted-boundary cases of
  `typed_messages_bind_type_version_and_domain`).
- The cache key is unambiguous (length-prefixed fields starting with the policy identifier) and
  binds the policy (C1).
- Re-encoding (clauses 6 and 10) never fires first through the decoder (table, row 6/10).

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
cd kernel && cargo test --locked -p woven-kernel          # strict lib tests, strict_corpus, strict_no_bypass, strict_message_types
python3 -I <repo>/verification/test_ed25519_strict_rust.py
python3 -I <repo>/kernel/mutants/test_run_strict_faults.py
python3 -I <repo>/kernel/mutants/run_strict_faults.py <repo> "$(mktemp -d)"
```
