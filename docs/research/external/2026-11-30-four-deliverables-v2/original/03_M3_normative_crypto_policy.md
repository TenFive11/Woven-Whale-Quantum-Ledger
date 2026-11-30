# M3 — WOVEN-ED25519-STRICT-1

**Status:** proposed normative policy for design acceptance; not implemented or independently verified on main. Baseline: archived `woven-maths-current.md` §7.1 and O12; pinned Python runner SHA-256 7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d; M1 Rust `crypto.rs` uses ed25519-dalek for signing. The original strict policy in O12 is the basis, not replaced by generic RFC compatibility.

## 1. Scope and objective

All application-level Ed25519 verification MUST implement one acceptance predicate; TLS P-256 certificate verification and SHA-256 certificate pinning remain separate. A valid signature does not imply authorization, freshness, roster membership or quorum. The complete protocol admission decision includes those checks. No runtime fallback to an unapproved verifier or a permissive backend. Preserve the frozen Python oracle and use a separate strict verification wrapper or new implementation; record deliberate differences. Legacy replay and migration must have explicit policy context, never silently mix different acceptance rules. Existing valid wire transcripts retain the same signed bytes unless a separately versioned message-format change is authorized.

## 2. Normative primitive

Use pure Ed25519 (RFC 8032 §5.1), not Ed25519ph, Ed25519ctx, X25519 or a different digest/signature convention. The input is exact public-key bytes A_enc (32 octets), exact message bytes m, and exact signature bytes σ=R_enc||S_enc (64 octets). Let p=2^255−19, L=2^252+27742317777372353535851937790883648493, d=−121665/121666 in F_p, B the RFC 8032 base point, O the group identity. The curve equation is −x²+y²=1+d x²y².

For either compressed point encoding e, decode 255-bit little-endian y and high-bit sign b. Require y<p; recover a valid x satisfying x²=(y²−1)/(d y²+1), rejecting failed decode; select x with parity b; reject x=0 with b=1. Re-encoding must equal e exactly. Require point P≠O and [L]P=O. This last requirement rejects all nonzero torsion components, not merely small-order points. Apply it to both A and R, including uncached/ad hoc public keys. An identity public key or identity R is rejected even if a backend accepts it.

Decode S as unsigned little-endian integer. Require 0≤S<L. Do not reduce S modulo L. Compute k = LE_integer(SHA-512(R_enc || A_enc || m)) mod L. Accept precisely when all checks pass and

    [S]B = R + [k]A.

Under these subgroup requirements the cofactored equation [8S]B=[8]R+[8k]A is equivalent: multiplication by 8 is a bijection on the prime-order group since gcd(8,L)=1. Thus the policy removes backend ambiguity between the two equation forms only after full admission. Small-order-only rejection does not establish subgroup membership. The identity R restriction is deliberately stricter than the base RFC acceptance rules; extremely rare otherwise valid signatures with R=O are outside the supported profile and must fail closed. S=0 is not categorically invalid: its equation and all other checks still apply.

Reference: RFC 8032 https://www.rfc-editor.org/rfc/rfc8032.html . Backend strict verification may implement fewer checks than the profile; audit the exact pinned library before relying on it.

## 3. Encoding and typed protocol binding

Primitive input is bytes. For new versioned protocol hex fields require exactly 64 ASCII hex characters for a key and 128 for a signature, no whitespace, prefix, Unicode or padding; emit lowercase canonical hex. For existing reference-format inputs, explicitly decide case/whitespace compatibility through measured tests before narrowing text admission. Never normalize signed message bytes after verification or accept ambiguous duplicated JSON fields. Use the existing canonical serialization for pinned protocol versions, reject conflicting types (including booleans as numbers), unknown/duplicate fields where the schema requires strict parsing, out-of-range integers and nonrepresentable values. Bound input sizes before decoding. Freeze exact canonical byte fixtures; do not assume arbitrary JSON canonicalizers are interchangeable.

The archived SignedVote signs canonical JSON containing type, domain, epoch, height, round, kind, value and signer. SignedProposal includes type, domain, epoch, height, round, value, valid_round, proof_qc_hash and proposer. Existing witness receipts use protocol 2 or 3 typed bodies and existing digest prefixes; preserve their exact bytes for compatibility. For new message types use an explicit versioned type/domain tag and bind every security-relevant field. Avoid raw concatenation without unambiguous framing. Bind generation, nonce and full state digest on anchored evidence; require exact request/receipt match before counting. Verify proposal proof certificates and recompute their hash from the correct canonical bytes. Bind roster transitions to current and next certified roster context; reject stale epochs and untrusted roots. A bare signature cannot be used as a certificate.

Policy identifier belongs to authenticated deployment/roster configuration and cache keys. Do not add a field to an existing signed message without protocol versioning. New domain/roster message formats must be explicitly designed in M4–M6. O14 (validator signature on witness ADVANCE, currently TLS-pin-only) is a distinct authorization obligation; M3 defines the verification policy it will consume, not an assertion that O14 is closed.

## 4. Mandatory architecture

- `admit_public_key(raw, policy) -> ValidatedKey` performs every point check, including torsion-free and identity rejection. A roster rejects duplicate public keys across identities/axes and duplicate identity labels; validate both before enabling it. Key admission alone does not authenticate membership.
- `verify_signature(validated_key, exact_body, raw_sig, policy) -> VerifiedSignature` performs complete R/S checks and approved backend equation verification. Non-success, missing provider, unsupported version, configuration mismatch, and decoding failure are rejection; operational errors may cause fail-closed startup or refusal, never fallback.
- `verify_vote`, `verify_proposal`, `verify_receipt`, `verify_certificate`, `verify_roster_transition`, and later recovery/light-client APIs additionally establish typed context and authorization. Certificates count distinct authorized identities; duplicate signer entries are refused under the strict profile. Reject inconsistent member votes, phase, domain, epoch, height, round and value.
- Cache only full verification results keyed by policy/version, public-key bytes, exact message bytes and signature (or a collision-resistant unambiguous commitment thereto). Cache membership/authorization separately with roster and generation binding; invalidation on policy or roster/generation change. Cache hit must never bypass context checks. Bound memory and input work; no accept-on-error.
- Inventory raw verification callers by source search and runtime probes. Do not make raw sign/verify functions available as an alternative production admission path. Tests may use an explicitly separate oracle. The archive has `ed25519_verify_any`, `Ed25519Keyring.verify_hex`, `verify_qc_for_roster`, `verify_proposal`, `parse_witness_reply`, `verify_seed_answers`, `verify_lock_cert` and node-side message paths; inventory current main rather than treating this as exhaustive. Preserve receipt signing and deterministic valid-vector bytes.

## 5. Candidate implementation choices

Retain the archive's locked ed25519-dalek 3.0.0 and curve25519-dalek 5.0.0 as candidates, subject to fresh dependency/security review and exact API behavior. Use reviewed point decoding, canonical re-encoding, prime-subgroup tests and signature verification from approved library primitives. Do not implement curve arithmetic afresh in production. The strict API name alone is not sufficient: verify the subgroup and canonicality predicates independently. For Python, use an approved provider plus a complete admission wrapper backed by vetted public-point validation; an FFI/shared policy adapter is possible, but keep an independent oracle for differential tests. Archived variable-time Python signing is not a production key-custody implementation. No claim about constant-time execution is made by this acceptance predicate. Require pinned provider identity/build, dependency hashes, locked offline builds, known-answer startup check and fail-closed provider selection. Maintain the project dependency-age rule and actual vulnerability review; no latest-main dependency audit was performed here.

## 6. Acceptance corpus and negative controls

| Family | Required result |
|---|---|
| RFC 8032 pure Ed25519 tests 1–3 and existing 200 derived keys | Valid vectors pass, unchanged deterministic signature bytes |
| All eight torsion subgroup encodings, in A and R | Reject including identity |
| Mixed-order points P+T with P nonzero prime-subgroup, T nonzero torsion | Reject in A and R; exercise syntactically canonical points |
| y=p through p+18, both sign bits; non-decodable points; negative zero | Reject |
| S=L, L+1, S+L variants, maximal 256-bit scalar | Reject without reduction |
| S=0 and L−1 | Check equation with all other rules; no invented blanket rejection |
| Length 0/31/33 key, 0/63/65 signature, malformed hex | Reject |
| Canonical identity key, R=identity, S=0 archive disagreement | Strict policy rejects even if both legacy providers accept |
| Canonical mixed-order algebraic fixtures | Admission rejects even if provider equation returns true |
| Bit flips, wrong message/key, domain/height/epoch/round/kind/value/signature substitution | Reject for invalid signature or context |
| Duplicated roster key, identity or QC member; cross-axis duplicate | Reject |
| Invalid/cross-context proof hash, stale generation/nonce, invalid cache admission | Reject |
| Provider unavailable, unapproved build, corrupted config | Fail closed |

Generate mixed-order and torsion fixtures independently using public-point operations, verify their claimed orders and record expected reason codes; do not use an invalid-equation-only fixture to test subgroup guards. Run primitive tests and typed protocol tests separately. Planted controls remove each guard in isolation (length, canonicality, negative zero, scalar bound, A subgroup, R subgroup, identity, equation, duplicate admission, context, cache binding, fail-closed backend). Each mutation must be caught by its intended case or a direct predicate-level assertion; where a stronger overlapping guard masks a mutation, test it directly and document redundancy instead of falsely claiming independent sensitivity. Include valid controls to reject an always-false verifier. Report exact outcomes, backend disagreement (expected legacy), unexpected divergence and failures distinctly.

## 7. Mathematical refinement target

For each approved backend b and canonical input domain D, show for all (A,m,σ)∈D that Verify_b^policy iff the predicate in §2. Prove each parser and admission check corresponds to the mathematical predicate; equation evaluation is a separately stated trusted-library correctness assumption unless verified. Typed protocol acceptance additionally requires the context predicates. Empirical differential equality on a finite corpus is Measured, not universal proof. Standard signature unforgeability and hash collision resistance remain explicit assumptions. Even strict policy does not prove protection against stolen keys or malicious signing authority.

## 8. Promotion gates

M3 design review → exact policy/version and migration decision → complete call-site inventory → failing-first corpus → approved provider and wrapper → all call sites gated → differential/mutation suite and frozen M1/M2/M2.1 regression → independent compatible execution and review. Until then O12 remains open. M4 and M6 must consume the same typed boundary. Production remains NO-GO.
