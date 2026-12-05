# WOVEN-ED25519-STRICT-1: the strict Ed25519 verification policy (M3-02 to M3-06)

Status: **normative policy text for research use; not implemented in production.** Production is
NO-GO. The specification model, the adversarial corpus and the legacy measurement exist and pass on
main's tree plus the commits that add them. Since 2026-12-01 the Rust boundary (M3-07,
`kernel/woven-kernel/src/strict/`) implements this policy; its correspondence to the model and its
evidence are in `boundary-correspondence.md` and `docs/research/probes/m3-boundary/`. This document
was written before the boundary and is otherwise unchanged.

Sources: the owner's ruling (`.claude/state.json`, decision "Phase 3 binding decisions", item 2,
2026-11-30); the owner-supplied normative text
`docs/research/external/2026-11-30-four-deliverables-v2/original/03_M3_normative_crypto_policy.md`
("03_M3"), treated as a specification; the M3 scout reports (crypto inventory, dependencies,
boundary) and their critics.

Files:

| File | What it is |
|---|---|
| `verification/ed25519_strict/spec.py` | `Verify_spec`, the executable specification model. A TEST ORACLE ONLY, never production code |
| `verification/ed25519_strict/corpus.py` | the deterministic corpus generator |
| `verification/ed25519_strict/corpus.json` | the corpus: 3028 vectors in 26 families, each with the verdict and reason the model derives |
| `verification/ed25519_strict/legacy.py` | the M3-02 harness: the pinned runner's two verifiers on the corpus |
| `verification/ed25519_strict/divergences.json` | the record of intentional divergences, with its environment pin |
| `verification/test_ed25519_strict_corpus.py` | the model against the corpus, planted controls, the equivalence and encoding counts |
| `verification/test_ed25519_strict_legacy.py` | the owner's domain rule against the legacy backends |

## 1. Identifier and version rules

- The policy identifier is **`WOVEN-ED25519-STRICT-1`**. The trailing `1` is the policy version
  (`spec.POLICY_ID`, `spec.POLICY_VERSION`).
- The identifier names a **set of accepted inputs** `(key bytes, message bytes, signature bytes)`
  and, for new versioned hex fields, a text-admission rule (section 4). Any change that accepts or
  rejects even one input differently is a new identifier (`WOVEN-ED25519-STRICT-2`, ...). An
  implementation change with the same accepted set keeps the identifier.
- Reason codes are diagnostics, not part of acceptance. They may be refined under the same
  identifier only if no verdict changes, the corpus is regenerated, and the change is recorded here.
- An identifier is never reused or redefined. A retired identifier stays defined so that material
  verified under it can be replayed under it, explicitly (section 7).
- The identifier belongs to authenticated deployment or roster configuration and to every
  verification cache key (section 8). It is not added as a field to an existing signed message
  (that would change wire bytes; section 7).

## 2. The predicate

Pure Ed25519 (RFC 8032 section 5.1), not Ed25519ph, Ed25519ctx or X25519. With
p = 2^255 - 19, L = 2^252 + 27742317777372353535851937790883648493, d = -121665/121666, B the RFC 8032
base point and O the identity, accept `(A_enc, m, sig)` **iff** all of:

1. `len(A_enc) = 32` and `len(sig) = 64`; `sig = R_enc || S_enc`.
2. `A_enc` and `R_enc` are canonical: the 255-bit y field is `< p`; x with
   `x^2 = (y^2 - 1)/(d y^2 + 1)` exists; not (`x = 0` and sign bit 1); and the re-encoding of the
   decoded point equals the input bytes.
3. `S = LE(S_enc)` satisfies `0 <= S < L`. S is never reduced.
4. `A != O`, `R != O`, `[L]A = O` and `[L]R = O`. The last two reject every nonzero torsion
   component, not only small-order points.
5. `k = LE(SHA-512(R_enc || A_enc || m)) mod L`, over the exact input bytes.
6. `[S]B = R + [k]A` (the cofactorless equation).

Signature validity is separate from roster membership, authorization and freshness. A valid signature
does not admit a message: the typed protocol checks (M3-07 and later, and M3-AUTH for O14) do.

`S = 0` and `S = L - 1` are not rejected as such: the equation decides. The corpus has no valid
signature with either value for an admitted A and R. Building one would need `R = [S]B - [k]A` with
`k` hashing `R`, a fixed point of SHA-512, and that is taken to be infeasible (**Assumed**, the hash
assumption of section 12; not shown). So the corpus checks that these values reach the equation and
fail there, not at the scalar bound.

## 3. Reason codes

`spec.CLAUSES` fixes the evaluation order. The first failing clause is the reported reason. The
order changes only the reason, never the verdict.

| Order | Clause (`spec.clause_*`) | Reason code | Rejects |
|---:|---|---|---|
| 1 | `key_length` | `KEY_LENGTH` | key not 32 bytes |
| 2 | `sig_length` | `SIG_LENGTH` | signature not 64 bytes |
| 3 | `a_y_range` | `A_Y_OUT_OF_RANGE` | y field of A >= p |
| 4 | `a_on_curve` | `A_NOT_ON_CURVE` | no x for A's y |
| 5 | `a_negative_zero` | `A_NEGATIVE_ZERO` | x = 0 with sign bit 1 |
| 6 | `a_reencoding` | `A_REENCODING_MISMATCH` | re-encoding differs from A_enc |
| 7-10 | `r_y_range`, `r_on_curve`, `r_negative_zero`, `r_reencoding` | `R_Y_OUT_OF_RANGE`, `R_NOT_ON_CURVE`, `R_NEGATIVE_ZERO`, `R_REENCODING_MISMATCH` | the same for R_enc |
| 11 | `s_range` | `S_OUT_OF_RANGE` | S >= L |
| 12 | `a_not_identity` | `A_IDENTITY` | A = O |
| 13 | `r_not_identity` | `R_IDENTITY` | R = O |
| 14 | `a_prime_order` | `A_NOT_PRIME_ORDER` | [L]A != O (small or mixed order) |
| 15 | `r_prime_order` | `R_NOT_PRIME_ORDER` | [L]R != O |
| 16 | `equation` | `EQUATION` | [S]B != R + [k]A |
| - | (all pass) | `OK` | - |
| text | `parse_hex_field` | `HEX_KEY_MALFORMED`, `HEX_SIG_MALFORMED` | section 4 |

`A_REENCODING_MISMATCH` and `R_REENCODING_MISMATCH` never fire first: with clauses 3 to 5 in place,
re-encoding always reproduces the input (section 9). They stay because the predicate states them, and
because they back up clauses 3 and 5 when either is removed.

## 4. Text layer (new versioned hex fields only)

The source of the current rule is 03_M3 section 3. A new versioned protocol hex field holds exactly 64
ASCII hex characters for a key and 128 for a signature. It may not contain whitespace, a prefix, a
sign, Unicode or padding, and emitters write lowercase. `spec.parse_hex_field` admits exactly `2n`
characters from `[0-9a-fA-F]`. Upper and mixed case are admitted because 03_M3 says "ASCII hex
characters". The ruling says nothing about text. Existing reference-format inputs keep their own
text rule (`bytes.fromhex`, which skips ASCII whitespace) until it is measured and decided (03_M3
section 3).

**Owner decision required before freeze: hex case.**

- The text rule is part of the policy identifier (section 1). If it is narrowed to lowercase after
  `WOVEN-ED25519-STRICT-1` is frozen, that is a new identifier, `WOVEN-ED25519-STRICT-2`.
- Admitting either case lets several texts name one key or signature: up to 2^(number of letters a-f)
  spellings. That is the same reason the divergence record gives for rejecting whitespace (section 6,
  text layer).
- It does not change any verdict on bytes. Verification and the cache key (section 8) work on decoded
  bytes. It matters only where the text itself serves as an identity, such as deduplication, replay
  or equivocation sets, or a hash over an envelope that carries the hex.
- The two options are: keep the rule as written in 03_M3 section 3 (either case on input, lowercase
  on output), or admit lowercase only, so that text and bytes correspond one to one. This
  implementation does not choose: it applies 03_M3 as written until the owner rules.

## 5. The domain rule

D_strict is a subset of D_legacy (owner ruling, item 2):

- inside the strict domain, compatibility with the pinned reference is required. Every corpus vector
  the model accepts, both legacy backends accept (**Measured**: 2206 of 2206, zero exceptions);
- every input a legacy backend accepts and the strict policy rejects is an intentional
  security-strengthening divergence, listed in `divergences.json` by corpus family and strict reason,
  with a reviewed rationale per reason;
- a new divergence fails `test_ed25519_strict_legacy.py`, and so does any vector the strict model
  accepts and a legacy backend rejects (that would be an unexpected semantic divergence; none occurs);
- the oracle is never modified to pass a differential test. The runner is loaded read-only through
  `verification/witness_m2/rig.py` `load_runner`, which checks sha256 `7fa457b6...eb9d`. The test
  leaves the runner's in-memory verification memo as it found it;
- if libcrypto cannot load, the libcrypto arm is skipped, not failed, as the brief allows. The skip
  is loud: the reason names the path and the error, and a banner of `!!! LEGACY ARM ... NOT
  MEASURED` lines on stderr says that the rule was checked on the pure-Python arm only. The banner is
  printed once at load and again after the test summary. The environment comparison includes the
  library path and the machine.

## 6. Measured legacy divergences

Environment (pinned in `divergences.json`): CPython 3.13.18, x86_64; runner sha256 `7fa457b6...eb9d`;
`WOVEN_ED25519_BACKEND` unset, backend selected `openssl`; the runner's libcrypto is
`OpenSSL 3.0.13 30 Jan 2024` at `/lib/x86_64-linux-gnu/libcrypto.so.3`. The `ssl` module links a
different build, OpenSSL 3.5.9, which no Ed25519 path here uses. Corpus sha256 `02d89ae2...8005`.
One environment and one OpenSSL build: nothing here says how another build behaves.

Arms: `runner_python` is the runner's `_ed25519_verify_uncached` (runner lines 668-680).
`runner_libcrypto` is the runner's `LibcryptoEd25519.verify` (`EVP_DigestVerify`, lines 751-765).

**Backend divergences** (byte inputs; the backend accepts and strict rejects; **Measured**, 3028
vectors):

| Family | Strict reason | runner_python | runner_libcrypto |
|---|---|---:|---:|
| `identity_key_identity_R_S0` | `A_IDENTITY` | 8 | 8 |
| `torsion_A` (T0, the identity) | `A_IDENTITY` | 1 | 1 |
| `torsion_A` (orders 2, 4, 8) | `A_NOT_PRIME_ORDER` | 7 | 7 |
| `mixed_order_A` | `A_NOT_PRIME_ORDER` | 7 | 7 |
| `mixed_order_both` | `A_NOT_PRIME_ORDER` | 7 | 7 |
| `torsion_R` (T0, the identity) | `R_IDENTITY` | 1 | 1 |
| `noncanonical_y_A` | `A_Y_OUT_OF_RANGE` | 0 | 4 |
| `torsion_noncanonical_A` | `A_Y_OUT_OF_RANGE` | 0 | 4 |
| `negative_zero_A` | `A_NEGATIVE_ZERO` | 0 | 2 |
| `torsion_noncanonical_A` | `A_NEGATIVE_ZERO` | 0 | 2 |
| **Total (vectors)** | | **31** | **43** |

By reason: `A_NOT_PRIME_ORDER` 21 and 21, `A_IDENTITY` 9 and 9, `R_IDENTITY` 1 and 1,
`A_Y_OUT_OF_RANGE` 0 and 8, `A_NEGATIVE_ZERO` 0 and 4.

**The libcrypto-only divergences are 6 distinct key encodings, each counted twice.**
`torsion_noncanonical_A` repeats 6 of the 40 encodings in `noncanonical_y_A` and `negative_zero_A`.
`divergences.json` lists them under `noncanonical_keys_accepted`:

| Key encoding (y field, sign bit) | Decodes to | Vectors |
|---|---|---:|
| y = 1, sign 1 (negative zero) | identity | 2 |
| y = p+1, sign 0 | identity | 2 |
| y = p+1, sign 1 | identity | 2 |
| y = p-1, sign 1 (negative zero) | order 2 | 2 |
| y = p, sign 0 | order 4 | 2 |
| y = p, sign 1 | order 4 | 2 |

Three of the six encode the **identity key**. For those, one signature (R = [r]B, S = r) verifies
every message, because [k]O = O. libcrypto 3.0.13 therefore accepts a message-independent
signature under three byte strings that name no signer. That is a validity issue, not only an
encoding issue. The canonical identity key is rejected by `A_IDENTITY` and accepted by both
backends (first rows). The other three are small-order points, which verify only the messages whose
k kills them.

**Text-layer divergences** (not attributed to a backend): 6 vectors, the same for every arm. Their
source is `bytes.fromhex`, the way the runner reads hex keys and signatures (runner 815-818, 1829,
2063). It skips ASCII whitespace, so it accepts these texts and decodes them to the same valid bytes:

- key text with a space between bytes, a leading space, or a trailing newline;
- signature text with a space between R and S, a trailing space, or a tab.

Strict rejects them under the new-field rule of section 4 (`HEX_KEY_MALFORMED` 3,
`HEX_SIG_MALFORMED` 3). These compare two text rules, not two verifiers. The reference-format text
rule stays as it is (section 4). Counted per arm, the totals including these are 37 and 49.

What the measurement also shows (**Measured**, this environment):

- Neither legacy backend accepts any of the 17 cofactored-only vectors, nor any non-canonical,
  small-order or mixed-order R that fails the cofactorless equation. Both behave as cofactorless
  verifiers on this corpus.
- libcrypto 3.0.13 accepts non-canonical A encodings (y >= p, negative zero) that the pure-Python
  verifier refuses, and refuses every non-canonical R (46 vectors). This reproduces the scouts'
  finding and O12's §7.1 observation.
- The two backends agree on every vector except the 12 vectors (6 keys) above.
- The runner's selected verifier (`ed25519_verify_any`) agrees with the libcrypto arm on every
  non-baseline vector. The RFC 8032 and 200 derived-key signatures are byte-identical from the
  model's generator, the runner's pure signer and its libcrypto signer.

## 7. Migration rules

1. **Existing wire bytes are unchanged.** Votes, proposals and witness receipts (protocol 2 and 3)
   keep their exact signed bytes and canonical serialization. No field is added to an existing signed
   message without a separately authorized, versioned format change.
2. **The pinned reference keeps its legacy verification.** The runner, its recorded fixtures and the
   M1, M2 and M2.1 suites are not re-pinned or re-recorded for M3. The strict policy lives in new,
   versioned code.
3. **New message types carry versioned type and domain tags.** Each new signed type binds an explicit
   type tag with a version, and a domain (deployment or roster) tag, into the signed bytes, with
   unambiguous framing, and binds every security-relevant field (03_M3 section 3). The boundary scout
   proposed `WOVEN-ED25519-STRICT-1/<type>/v<n>`, a 0x00 byte, then the canonical body, as a
   proposal only. Old untagged bodies start with `{`, so they cannot equal a tagged message. The
   format itself is M4 to M6 design.
4. **The policy identifier goes in cache keys** (section 8) and in the authenticated configuration
   that selects a verifier.
5. **No silent mixing of policies.** Every verification names its policy. The strict and legacy
   verifiers share no cache, no fallback and no result. A verdict under one policy is never reused
   under another. Legacy replay runs under the legacy policy explicitly, labelled as such. There is
   no runtime fallback from strict to legacy, to a permissive backend, or to the pure-Python model.
   A missing provider, unsupported version or configuration mismatch is a rejection or a fail-closed
   start, never a fallback.
6. **Committed fixtures.** The boundary scout measured 1319 distinct recorded (key, body, signature)
   triples, 0 failing, under a *candidate* predicate close to this one but without the mixed-order
   check. Running exactly STRICT-1 over the recorded fixtures is M3-10 work (**Open**). Every
   recorded key and signature is honest RFC 8032 output, so they are expected to pass (**Argued**).

## 8. Cache-key rule

- A verification cache stores only **full** verification results: the whole predicate, not one clause.
- Its key is `(policy identifier, exact public-key bytes, exact message bytes, exact signature bytes)`,
  or a collision-resistant, unambiguous commitment to exactly that tuple (for example a hash over
  length-prefixed fields that starts with the policy identifier). Never a parsed or normalized form.
- Key admission (clauses 1 to 4 for A) may be cached separately, keyed by `(policy identifier, key
  bytes)`.
- Membership and authorization are cached separately, bound to roster and generation, and
  invalidated when the policy, roster or generation changes. A cache hit never bypasses typed context
  checks.
- Caches are bounded. An error is a rejection, never an accept.
- The legacy memo (`_VERIFY_CACHE`, runner 653-665, keyed `(pub, msg, sig)` with no policy) must never
  serve a strict verification.

## 9. What the corpus shows about the guards

The planted controls of `test_ed25519_strict_corpus.py` each remove one guard's clauses from the model
(**Measured**, 3028 vectors). The model's equation is cofactorless, and the levels below hold for
that equation only. The last row shows what changes under a cofactored one.

| Guard removed | Caught at the verdict by | Caught only at the reason by |
|---|---|---|
| length (`key_length`, `sig_length`) | `length` | - |
| scalar bound (`s_range`) | `scalar_out_of_range` | `bitflip` |
| A subgroup (`a_prime_order`) | `mixed_order_A`, `torsion_A` | `mixed_order_both`, `cofactored_only`, `bitflip` |
| identity (`a_not_identity`, `r_not_identity`) | `identity_key_identity_R_S0`, `torsion_A`, `torsion_R` | - |
| A identity alone | `torsion_A` | `identity_key_identity_R_S0` |
| R identity alone | `torsion_R` | - |
| equation | `bitflip`, `wrong_message`, `wrong_key`, `scalar_edge` | - |
| canonicality (`*_y_range`, `*_reencoding`) | - (masked) | the four non-canonical families |
| negative zero (`*_negative_zero`) | - (masked) | `negative_zero_A/_R`, `torsion_noncanonical_A/_R` |
| R subgroup (`r_prime_order`) | - (masked, cofactorless equation only) | `mixed_order_R`, `torsion_R`, `cofactored_only`, `bitflip` |
| R subgroup, with the equation replaced by the cofactored one | `torsion_R` 7, `mixed_order_R` 7, `cofactored_only` 7 (21 vectors) | - |

The masked guards are stated as redundant at the verdict, not claimed as independently sensitive
(03_M3 section 6). Each masking is tested directly:

- **Canonicality and negative zero.** All 40 non-canonical encodings are rejected at decoding. Under
  a permissive decoder (y reduced mod p, the sign of x = 0 ignored), 14 of them are not on the curve
  and 26 decode: 3 to the identity, 3 to small-order points and 20 to mixed-order points. None
  decodes to a prime-order point (**Measured**, exhaustive over the 40). So the identity and subgroup
  guards reject every one of them as well. With those guards removed too, the corpus catches the
  canonicality and negative-zero mutants at the verdict.
- **R subgroup: masked under the cofactorless equation only.** Once `[L]A = O` and
  `[S]B = R + [k]A` hold, `R = [S]B - [k]A` lies in the subgroup generated by B, so `[L]R = O`
  follows (**Argued**). The clause is checked directly on all 14 corpus R points of small or mixed
  order. Each of those fixtures satisfies the cofactored equation and fails the cofactorless one
  (asserted), so none is an invalid-equation-only fixture. Under the cofactored equation
  `[8][S]B = [8](R + [k]A)` the masking disappears. With every subgroup clause kept, the cofactored
  equation changes no verdict (the equivalence below). With the R-subgroup clause removed, the corpus
  catches it **at the verdict** on 21 vectors (**Measured**, `test_r_subgroup_under_cofactored_equation`).
- **What this means for M3-07.** The Rust boundary trusts the library's evaluation of the equation
  (03_M3 section 7), and the library's convention is not part of the predicate. The R-subgroup check
  there must therefore have its own direct, per-clause test, a planted fault that removes it and is
  caught at the clause, independent of which equation form the backend uses. A corpus verdict is not
  enough: under a cofactorless backend no corpus vector can show the fault.
- **Always-true and always-false verifiers** are caught: 822 negative vectors and 2206 valid vectors.

**The exhaustive non-canonical count.** The set has 40 members: 19 y fields from p to p+18 (that is,
2^255 - 1), each with 2 sign bits, plus 2 negative-zero encodings (y = 1 and y = p - 1 with the sign
bit set). The range part is enumerated (**Measured**). That x = 0 happens only at y = ±1 follows from
the curve equation, y^2 = 1 (**Argued**). That no other encoding with y < p fails re-encoding is
**Argued** (the decoded x has the requested parity whenever x != 0). It is checked on 4096 derived
encodings (**Measured**, a sample). The critic's count of 40 is confirmed.

**Cofactored and cofactorless equivalence.** On the admitted domain (every clause but the equation
passes), `[8][S]B = [8](R + [k]A)` iff `[S]B = R + [k]A`. The difference point lies in the
prime-order subgroup, and multiplication by 8 is a bijection there, since gcd(8, L) = 1
(**Argued**). It holds on all 2547 admitted byte vectors, 2203 with the equation true and 344 with it
false (**Measured**). Outside the admitted domain, 37 corpus vectors separate the two forms.

## 10. Deliberate differences from the pinned reference

Against the runner's pure-Python verifier (runner 542-680) and its libcrypto backend (683-797):

| Point | Pinned reference | STRICT-1 |
|---|---|---|
| Identity A | accepted by both (A = O, R = O, S = 0 verifies every message) | rejected, `A_IDENTITY` |
| Identity R | accepted by both when S = k*a | rejected, `R_IDENTITY` (stricter than RFC 8032) |
| Small-order and mixed-order A | accepted by both when the cofactorless equation holds | rejected, `A_NOT_PRIME_ORDER` |
| Small-order and mixed-order R | no check (the cofactorless equation rejects them in practice) | rejected, `R_NOT_PRIME_ORDER` |
| Non-canonical A (y >= p, negative zero) | pure: rejected; libcrypto 3.0.13: accepted | rejected |
| Non-canonical R | rejected by both | rejected |
| S >= L | rejected by both | rejected |
| Re-encoding check | none (implied by y < p and negative zero in the pure code) | stated as its own clause |
| Equation | cofactorless (both, by measurement) | cofactorless; equivalent to cofactored on the admitted domain |
| Lengths | 32 and 64, else false | same, with a reason code |
| Hex text | `bytes.fromhex`: whitespace between and around bytes accepted | new fields: exactly 2n ASCII hex digits, either case (owner decision pending, section 4) |
| Result | a bare boolean | a verdict and a reason code |
| Memo | `_VERIFY_CACHE` keyed `(pub, msg, sig)`, python backend only | the cache-key rule of section 8 |
| Backend selection | silent fallback to pure Python if libcrypto fails to load (768-787) | no fallback; fail closed (to be enforced in M3-07) |

Nothing in the runner changes. These differences are what the divergence record measures.

## 11. Where 03_M3 and the owner's ruling differ

- **Dependency pin.** 03_M3 section 5 names `curve25519-dalek` 5.0.0 as a candidate. The ruling's
  item 1 (SEC-EX-2026-001) supersedes it: 5.0.0 is affected by RUSTSEC-2026-0620, adopt 5.1.0 once
  its provenance is verified, and until then use an explicitly verified unaffected backend. This does
  not touch the predicate. It is M3-07 and M3-09 work.
- **O14.** 03_M3 says M3 defines the policy that O14 will consume. The ruling moves O14 to the
  separate package M3-AUTH. The two are consistent. The ruling is the more specific.
- **The predicate.** No difference found. Both state the same clauses: exact lengths, canonical A and
  R including negative zero and re-encoding, `0 <= S < L` without reduction, `A != O`, `R != O`,
  `[L]A = O`, `[L]R = O`, `k` over `R_enc || A_enc || m`, and the cofactorless equation.
- **Text admission.** The ruling is silent on hex text. 03_M3 section 3, the source of the current
  rule, says "exactly 64 ASCII hex characters" and "emit lowercase", and this implementation admits
  either case on input. That is the owner decision required before freeze in section 4. Narrowing
  the rule after the identifier is frozen makes it `WOVEN-ED25519-STRICT-2`.
- **Corpus scope.** 03_M3's table also lists typed-protocol rows: context substitution, duplicate
  roster keys or QC members, cross-context proof hashes, stale generation or nonce, cache admission,
  and provider failure. The ruling requires typed context, authorization and cache binding as
  independent coverage. Those rows need the M3-07 boundary and are not in this corpus (**Open**).

## 12. Honest labels

| Claim | Label |
|---|---|
| The model reproduces RFC 8032 section 7.1 tests 1 to 3 (keys, signatures, acceptance) | **Measured** |
| The model agrees with the runner's signers byte for byte on the 200 derived keys | **Measured** |
| Every expected verdict in the corpus is the model's; the corpus regenerates byte for byte | **Measured** |
| The model implements the owner's predicate | **Argued** (clause-by-clause reading; one named function per clause) |
| Cofactored and cofactorless equivalence on the admitted domain | **Argued** (gcd(8, L) = 1); **Measured** on 2547 corpus vectors |
| 40 non-canonical encodings in all | **Measured** for y >= p; **Argued** for x = 0; **Measured** sample for the rest |
| R-subgroup redundancy at the verdict, under the cofactorless equation only | **Argued**; under a cofactored equation it is not redundant (**Measured**, 21 vectors) |
| No valid signature with S = 0 or S = L - 1 can be built for an admitted A and R | **Assumed** (SHA-512) |
| Legacy divergences and D_strict within D_legacy | **Measured**, one environment, one finite corpus; not universal |
| Any production backend (Rust boundary, dalek `verify_strict` plus admission) conforms to STRICT-1 | The M3-07 Rust boundary agrees with the model on all 3028 corpus vectors on both paths and catches 15 of 15 planted faults (**Measured**, one environment, finite corpus; `docs/research/probes/m3-boundary/`); conformance beyond the corpus is **Argued** (`boundary-correspondence.md`) |
| Unforgeability of Ed25519, collision resistance of SHA-512 | **Assumed** |
| Constant-time behaviour of anything here | not claimed (the model is variable-time by design) |

Nothing here is Proved or Model-checked. A finite differential corpus is Measured, not a proof
(03_M3 section 7).

## 13. Reproduce

From a temporary directory, never with `-O`:

```
python3 -I <repo>/verification/test_ed25519_strict_corpus.py     # about 80 s
python3 -I <repo>/verification/test_ed25519_strict_legacy.py     # about 12 s
python3 -I <repo>/verification/ed25519_strict/corpus.py --check  # corpus.json matches the generator
python3 -I <repo>/verification/ed25519_strict/legacy.py --check  # divergences.json matches the measurement
```

Both `--check` modes and both tests compare the committed files byte for byte. `--write` regenerates
either file. A regenerated record is reviewed before it is committed: a new
class or an `UNREVIEWED` rationale fails the legacy test.
