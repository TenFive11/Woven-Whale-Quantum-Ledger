//! WOVEN-ED25519-STRICT-1: the mandatory application-level Ed25519 verification boundary (M3-07).
//!
//! Every application-level signature check in `kernel/` goes through this module; nothing else
//! names a verification API (`kernel/woven-kernel/tests/strict_no_bypass.rs` scans for it). TLS
//! certificate verification (rustls, ring, webpki in `woven-witness`) is separate and out of scope
//! (owner ruling, Phase 3 item 2; O14 is M3-AUTH, not M3).
//!
//! The predicate (`docs/research/m3/strict-policy.md` section 2) accepts `(A_enc, m, sig)` iff:
//! exact lengths; canonical A and R (y < p, on the curve, no negative zero, re-encoding equal);
//! `0 <= S < L`; `A != O`, `R != O`, `[L]A = O`, `[L]R = O`; and `[S]B = R + [k]A` with
//! `k = SHA-512(R_enc || A_enc || m) mod L`. The reason codes and the evaluation order are those of
//! the specification model `verification/ed25519_strict/spec.py` (`Reason::ALL`, `CLAUSES`).
//!
//! No curve arithmetic is written here. The clauses call reviewed library APIs:
//! `CompressedEdwardsY::decompress` and `EdwardsPoint::compress` (curve25519-dalek),
//! `IsIdentity::is_identity`, `EdwardsPoint::is_torsion_free` (`[L]P = O`),
//! `Scalar::from_canonical_bytes`, and `ed25519_dalek::VerifyingKey::verify_strict` for the
//! equation. First-party code only splits and compares bytes: the y-range clause compares the
//! 255-bit y field with the encoding of p, and the negative-zero clause compares it with the
//! encodings of 1 and p - 1, the only y values whose x is 0 (from the curve equation, x = 0 iff
//! y^2 = 1).
//!
//! Signature validity is not admission of a message: roster membership, authorization and
//! freshness are separate checks of the typed protocol, outside this module. Nothing here is
//! constant-time, and nothing here is claimed to be: every input is public.
//!
//! Each clause's decisive line carries a `// guard:strict_*` marker, replaced one at a time by the
//! planted-fault runner `kernel/mutants/run_strict_faults.py`.

use std::collections::HashSet;
use std::marker::PhantomData;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

#[cfg(test)]
mod tests;

/// The policy identifier. The trailing `1` is the policy version.
pub const POLICY_ID: &str = "WOVEN-ED25519-STRICT-1";
pub const POLICY_VERSION: u32 = 1;

/// The verification policy a caller names. There is no fallback to another policy, a permissive
/// backend or the pure-Python model: a policy this enum does not name cannot be requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Policy {
    Strict1,
}

impl Policy {
    pub const fn id(self) -> &'static str {
        match self {
            Policy::Strict1 => POLICY_ID,
        }
    }
}

/// Why an input is rejected: one variant per reason code of the specification model, in its
/// order (`spec.REASONS` without `OK`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    KeyLength,
    SigLength,
    AYOutOfRange,
    ANotOnCurve,
    ANegativeZero,
    AReencodingMismatch,
    RYOutOfRange,
    RNotOnCurve,
    RNegativeZero,
    RReencodingMismatch,
    SOutOfRange,
    AIdentity,
    RIdentity,
    ANotPrimeOrder,
    RNotPrimeOrder,
    Equation,
    HexKeyMalformed,
    HexSigMalformed,
    /// Not a predicate reason (not in `ALL`, never produced on bytes): the key was admitted under
    /// another policy than the one `verify` was asked to apply.
    PolicyMismatch,
}

/// The code of an accepted input (`spec.OK`).
pub const OK_CODE: &str = "OK";

impl Reason {
    pub const ALL: [Reason; 18] = [
        Reason::KeyLength,
        Reason::SigLength,
        Reason::AYOutOfRange,
        Reason::ANotOnCurve,
        Reason::ANegativeZero,
        Reason::AReencodingMismatch,
        Reason::RYOutOfRange,
        Reason::RNotOnCurve,
        Reason::RNegativeZero,
        Reason::RReencodingMismatch,
        Reason::SOutOfRange,
        Reason::AIdentity,
        Reason::RIdentity,
        Reason::ANotPrimeOrder,
        Reason::RNotPrimeOrder,
        Reason::Equation,
        Reason::HexKeyMalformed,
        Reason::HexSigMalformed,
    ];

    /// The specification model's reason code.
    pub const fn code(self) -> &'static str {
        match self {
            Reason::KeyLength => "KEY_LENGTH",
            Reason::SigLength => "SIG_LENGTH",
            Reason::AYOutOfRange => "A_Y_OUT_OF_RANGE",
            Reason::ANotOnCurve => "A_NOT_ON_CURVE",
            Reason::ANegativeZero => "A_NEGATIVE_ZERO",
            Reason::AReencodingMismatch => "A_REENCODING_MISMATCH",
            Reason::RYOutOfRange => "R_Y_OUT_OF_RANGE",
            Reason::RNotOnCurve => "R_NOT_ON_CURVE",
            Reason::RNegativeZero => "R_NEGATIVE_ZERO",
            Reason::RReencodingMismatch => "R_REENCODING_MISMATCH",
            Reason::SOutOfRange => "S_OUT_OF_RANGE",
            Reason::AIdentity => "A_IDENTITY",
            Reason::RIdentity => "R_IDENTITY",
            Reason::ANotPrimeOrder => "A_NOT_PRIME_ORDER",
            Reason::RNotPrimeOrder => "R_NOT_PRIME_ORDER",
            Reason::Equation => "EQUATION",
            Reason::HexKeyMalformed => "HEX_KEY_MALFORMED",
            Reason::HexSigMalformed => "HEX_SIG_MALFORMED",
            Reason::PolicyMismatch => "POLICY_MISMATCH",
        }
    }
}

/// The byte-level clauses in the specification model's evaluation order (`spec.CLAUSES`), with the
/// reason each reports. The first failing clause is the reported reason; the order changes only
/// the reason, never the verdict.
pub const CLAUSES: [(&str, Reason); 16] = [
    ("key_length", Reason::KeyLength),
    ("sig_length", Reason::SigLength),
    ("a_y_range", Reason::AYOutOfRange),
    ("a_on_curve", Reason::ANotOnCurve),
    ("a_negative_zero", Reason::ANegativeZero),
    ("a_reencoding", Reason::AReencodingMismatch),
    ("r_y_range", Reason::RYOutOfRange),
    ("r_on_curve", Reason::RNotOnCurve),
    ("r_negative_zero", Reason::RNegativeZero),
    ("r_reencoding", Reason::RReencodingMismatch),
    ("s_range", Reason::SOutOfRange),
    ("a_not_identity", Reason::AIdentity),
    ("r_not_identity", Reason::RIdentity),
    ("a_prime_order", Reason::ANotPrimeOrder),
    ("r_prime_order", Reason::RNotPrimeOrder),
    ("equation", Reason::Equation),
];

// ------------------------------------------------------------------------------ encoding clauses

/// p = 2^255 - 19, little-endian.
const P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
/// y = 1, little-endian (the identity's y).
const Y_ONE: [u8; 32] = [
    0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
/// y = p - 1, little-endian (the order-2 point's y).
const Y_P_MINUS_ONE: [u8; 32] = [
    0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    A,
    R,
}

impl Side {
    /// (y range, on curve, negative zero, re-encoding) reasons of this side.
    const fn reasons(self) -> (Reason, Reason, Reason, Reason) {
        match self {
            Side::A => (
                Reason::AYOutOfRange,
                Reason::ANotOnCurve,
                Reason::ANegativeZero,
                Reason::AReencodingMismatch,
            ),
            Side::R => (
                Reason::RYOutOfRange,
                Reason::RNotOnCurve,
                Reason::RNegativeZero,
                Reason::RReencodingMismatch,
            ),
        }
    }
}

/// The 255-bit y field of an encoding (bit 255, the sign of x, cleared).
fn y_field(enc: &[u8; 32]) -> [u8; 32] {
    let mut y = *enc;
    y[31] &= 0x7f;
    y
}

fn sign_bit(enc: &[u8; 32]) -> bool {
    enc[31] & 0x80 != 0
}

/// y field >= p: a comparison of two little-endian integers, most significant byte first.
fn y_out_of_range(enc: &[u8; 32]) -> bool {
    let y = y_field(enc);
    for i in (0..32).rev() {
        if y[i] != P_LE[i] {
            return y[i] > P_LE[i];
        }
    }
    true
}

/// The sign bit is set and x = 0. For a y field below p, x = 0 iff y = 1 or y = p - 1.
fn negative_zero(enc: &[u8; 32]) -> bool {
    let y = y_field(enc);
    sign_bit(enc) && (y == Y_ONE || y == Y_P_MINUS_ONE)
}

/// Clause 3 (A) or 7 (R): y < p.
fn y_range_clause(enc: &[u8; 32], side: Side) -> Result<(), Reason> {
    if y_out_of_range(enc) { Err(side.reasons().0) } else { Ok(()) } // guard:strict_y_range
}

/// Clause 4 (A) or 8 (R): the encoding decodes (an x exists for its y).
fn on_curve_clause(enc: &[u8; 32], side: Side) -> Result<EdwardsPoint, Reason> {
    let decoded = CompressedEdwardsY(*enc).decompress();
    decoded.ok_or(side.reasons().1) // guard:strict_on_curve
}

/// Clause 5 (A) or 9 (R): not x = 0 with the sign bit set.
fn negative_zero_clause(enc: &[u8; 32], side: Side) -> Result<(), Reason> {
    if negative_zero(enc) { Err(side.reasons().2) } else { Ok(()) } // guard:strict_negative_zero
}

/// Clause 6 (A) or 10 (R): the library's canonical re-encoding of the decoded point is the input.
/// Never fires first: with clauses 3 and 5 passed it always holds (Argued; strict-policy.md
/// section 3), so its direct test calls this function on a point and an encoding that differ.
fn reencoding_clause(point: &EdwardsPoint, enc: &[u8; 32], side: Side) -> Result<(), Reason> {
    if point.compress().to_bytes() != *enc { Err(side.reasons().3) } else { Ok(()) } // guard:strict_reencoding
}

/// Clauses 3 to 6 (A) or 7 to 10 (R): the policy's point decoder, in the model's order.
fn decode_point(enc: &[u8; 32], side: Side) -> Result<EdwardsPoint, Reason> {
    y_range_clause(enc, side)?;
    let point = on_curve_clause(enc, side)?;
    negative_zero_clause(enc, side)?;
    reencoding_clause(&point, enc, side)?;
    Ok(point)
}

// ------------------------------------------------------------------------------ the other clauses

/// Clause 1.
fn key_length(key: &[u8]) -> Result<[u8; 32], Reason> {
    if key.len() != 32 { return Err(Reason::KeyLength); } // guard:strict_key_length
    let mut a = [0u8; 32];
    a.copy_from_slice(&key[..32]);
    Ok(a)
}

/// Clause 2.
fn sig_length(sig: &[u8]) -> Result<[u8; 64], Reason> {
    if sig.len() != 64 { return Err(Reason::SigLength); } // guard:strict_sig_length
    let mut s = [0u8; 64];
    s.copy_from_slice(&sig[..64]);
    Ok(s)
}

/// `R_enc` and `S_enc` of a 64-byte signature.
fn split_signature(sig: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    s.copy_from_slice(&sig[32..]);
    (r, s)
}

/// Clause 11: `0 <= S < L`, S never reduced (bit 255 set is out of range too).
fn s_range(s_enc: &[u8; 32]) -> Result<(), Reason> {
    let canonical = Option::<Scalar>::from(Scalar::from_canonical_bytes(*s_enc));
    if canonical.is_none() { return Err(Reason::SOutOfRange); } // guard:strict_s_range
    Ok(())
}

/// Clause 12.
fn a_not_identity(a: &EdwardsPoint) -> Result<(), Reason> {
    if a.is_identity() { return Err(Reason::AIdentity); } // guard:strict_a_identity
    Ok(())
}

/// Clause 13.
fn r_not_identity(r: &EdwardsPoint) -> Result<(), Reason> {
    if r.is_identity() { return Err(Reason::RIdentity); } // guard:strict_r_identity
    Ok(())
}

/// Clause 14: `[L]A = O` rejects every nonzero torsion component, small or mixed order.
fn a_prime_order(a: &EdwardsPoint) -> Result<(), Reason> {
    if !a.is_torsion_free() { return Err(Reason::ANotPrimeOrder); } // guard:strict_a_prime_order
    Ok(())
}

/// Clause 15: `[L]R = O`. Implied by clause 14 and the cofactorless equation (Argued), so the
/// corpus cannot show its removal at the verdict; its direct tests are in `tests.rs`.
fn r_prime_order(r: &EdwardsPoint) -> Result<(), Reason> {
    if !r.is_torsion_free() { return Err(Reason::RNotPrimeOrder); } // guard:strict_r_prime_order
    Ok(())
}

/// Clause 16: `[S]B = R + [k]A`, cofactorless, through `verify_strict` (SHA-512 over
/// `R_enc || A_enc || m` as given, `vartime_double_scalar_mul_basepoint`, byte comparison with
/// `R_enc`). Its own small-order, S and R checks are subsumed by clauses 7 to 15.
fn equation(key: &VerifyingKey, msg: &[u8], sig: &[u8; 64]) -> Result<(), Reason> {
    let signature = Signature::from_bytes(sig);
    if key.verify_strict(msg, &signature).is_err() { return Err(Reason::Equation); } // guard:strict_equation
    Ok(())
}

/// A `VerifyingKey` for bytes that passed clauses 1 to 6. Fails closed on the (unreachable)
/// decoding failure.
fn verifying_key(a_enc: &[u8; 32]) -> Result<VerifyingKey, Reason> {
    VerifyingKey::from_bytes(a_enc).map_err(|_| Reason::ANotOnCurve)
}

/// Every clause in the model's order over exact bytes (the conformance path).
fn evaluate(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Reason> {
    let a_enc = key_length(key)?;
    let sig = sig_length(sig)?;
    let (r_enc, s_enc) = split_signature(&sig);
    let a = decode_point(&a_enc, Side::A)?;
    let r = decode_point(&r_enc, Side::R)?;
    s_range(&s_enc)?;
    a_not_identity(&a)?;
    r_not_identity(&r)?;
    a_prime_order(&a)?;
    r_prime_order(&r)?;
    equation(&verifying_key(&a_enc)?, msg, &sig)
}

// ------------------------------------------------------------------------------ key admission

/// A public key that passed clauses 1, 3 to 6, 12 and 14 under the policy it records. Only
/// `admit_public_key` constructs one (private fields; every first-party crate root is
/// `#![forbid(unsafe_code)]`). Admission is bound to (policy identifier, key bytes)
/// (strict-policy.md section 8): `verify` rejects a key admitted under another policy.
#[derive(Clone, Debug)]
pub struct AdmittedKey {
    policy_id: &'static str,
    bytes: [u8; 32],
    key: VerifyingKey,
}

impl AdmittedKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The identifier of the policy that admitted this key.
    pub fn policy_id(&self) -> &'static str {
        self.policy_id
    }
}

/// Key admission under WOVEN-ED25519-STRICT-1: the A clauses (length, canonical encoding, not the
/// identity, prime order). It may be cached per `(policy identifier, key bytes)` (strict-policy.md
/// section 8); the key records the policy.
pub fn admit_public_key(bytes: &[u8]) -> Result<AdmittedKey, Reason> {
    let a_enc = key_length(bytes)?;
    let a = decode_point(&a_enc, Side::A)?;
    a_not_identity(&a)?;
    a_prime_order(&a)?;
    Ok(AdmittedKey {
        policy_id: POLICY_ID,
        bytes: a_enc,
        key: verifying_key(&a_enc)?,
    })
}

/// The signature clauses for an admitted key over exact message bytes (2, 7 to 11, 13, 15, 16).
/// With the A clauses done at admission, the verdict is the model's; when both the key and the
/// signature fail, the reason may be a different failing clause than the model's first.
fn check_signature(key: &AdmittedKey, msg: &[u8], sig: &[u8]) -> Result<(), Reason> {
    let sig = sig_length(sig)?;
    let (r_enc, s_enc) = split_signature(&sig);
    let r = decode_point(&r_enc, Side::R)?;
    s_range(&s_enc)?;
    r_not_identity(&r)?;
    r_prime_order(&r)?;
    equation(&key.key, msg, &sig)
}

// ------------------------------------------------------------------------------ text layer

/// 03_M3 section 3, new versioned protocol hex fields: exactly `2 * nbytes` ASCII hex digits,
/// either case (the owner's hex-case decision keeps either case on input); no whitespace, prefix,
/// sign, Unicode or padding.
pub fn parse_hex_field(text: &str, nbytes: usize) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    if b.len() != 2 * nbytes || !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    };
    Some(b.chunks(2).map(|p| (nibble(p[0]) << 4) | nibble(p[1])).collect())
}

/// A key hex field: 32 bytes, or `HEX_KEY_MALFORMED`.
pub fn parse_key_hex(text: &str) -> Result<Vec<u8>, Reason> {
    parse_hex_field(text, 32).ok_or(Reason::HexKeyMalformed)
}

/// A signature hex field: 64 bytes, or `HEX_SIG_MALFORMED`.
pub fn parse_signature_hex(text: &str) -> Result<Vec<u8>, Reason> {
    parse_hex_field(text, 64).ok_or(Reason::HexSigMalformed)
}

// ------------------------------------------------------------------------------ typed messages

/// A signed message type: a versioned type tag. The tag is 1 to 32 characters of `[A-Z0-9_]`.
/// Types are separated by (`TYPE_TAG`, `VERSION`), not by the Rust type, so every pair must be
/// unique (review M3-07 m-3 and its re-review). No type outside the registry may implement this
/// trait; the re-review's two probes must not compile:
///
/// ```compile_fail,E0277
/// use woven_kernel::strict::MessageType as Mt;
/// struct Dup;
/// impl Mt for Dup {
///     const TYPE_TAG: &'static str = "VOTE";
///     const VERSION: u32 = 1;
/// }
/// ```
///
/// ```compile_fail,E0277
/// use woven_kernel::strict::MessageType;
/// struct Dup;
/// impl MessageType
///     for Dup {
///     const TYPE_TAG: &'static str = "VOTE";
///     const VERSION: u32 = 1;
/// }
/// ```
pub trait MessageType: sealed::Sealed {
    const TYPE_TAG: &'static str;
    const VERSION: u32;
}

mod sealed {
    /// Implemented only by `message_types!` in this module, so no type elsewhere can be a
    /// `MessageType` (the trait is public, this module is not). Outside `strict/` the compiler
    /// enforces this (E0603, E0277). Inside `strict/`, where `sealed` can be named,
    /// `tests/strict_no_bypass.rs` allows the identifier `Sealed` exactly three times, all in this
    /// file (this definition, the supertrait bound, the registry's one `impl`), so a hand-written
    /// implementation, an alias or a macro argument naming it is a finding (lexical).
    pub trait Sealed {}
}

const fn str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// A type tag is 1 to 32 bytes of `[A-Z0-9_]` (no `/`, so the frame stays unambiguous).
pub const fn type_tag_is_valid(tag: &str) -> bool {
    let b = tag.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// Every tag is valid and no (type tag, version) occurs twice.
pub const fn registry_is_valid(list: &[(&str, u32)]) -> bool {
    let mut i = 0;
    while i < list.len() {
        if !type_tag_is_valid(list[i].0) {
            return false;
        }
        let mut j = i + 1;
        while j < list.len() {
            if list[i].1 == list[j].1 && str_eq(list[i].0, list[j].0) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// The message-type registry: the one place a `MessageType` is implemented. Each entry defines a
/// marker type, implements the sealed trait for it, and adds its pair to `MESSAGE_TYPES`, whose
/// uniqueness and tag validity a const assertion checks at compile time.
macro_rules! message_types {
    ($($(#[$attr:meta])* $name:ident = ($tag:literal, $version:literal);)*) => {
        $(
            $(#[$attr])*
            pub struct $name;
            $(#[$attr])*
            impl sealed::Sealed for $name {}
            $(#[$attr])*
            impl MessageType for $name {
                const TYPE_TAG: &'static str = $tag;
                const VERSION: u32 = $version;
            }
        )*
        /// Every registered (type tag, version).
        pub const MESSAGE_TYPES: &[(&str, u32)] = &[$($(#[$attr])* ($tag, $version)),*];
        const _: () = assert!(
            registry_is_valid(MESSAGE_TYPES),
            "MESSAGE_TYPES: a duplicate (type tag, version) or a malformed type tag"
        );
    };
}

message_types! {
    // Production message types are registered here (M4 to M6 own their formats); none exists yet.
    // The boundary's own tests use these three, compiled in tests only.
    #[cfg(test)] TestVote = ("VOTE", 1);
    #[cfg(test)] TestVoteV2 = ("VOTE", 2);
    #[cfg(test)] TestProposal = ("PROPOSAL", 1);
}

/// The deployment or roster domain a message is bound to: 1 to 255 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DomainTag(Vec<u8>);

impl DomainTag {
    pub fn new(bytes: &[u8]) -> Option<DomainTag> {
        (!bytes.is_empty() && bytes.len() <= 255).then(|| DomainTag(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The framing prefix of every typed message. Research framing, not frozen: the signed format of
/// new message types is M4 to M6 design (strict-policy.md section 7, item 3). The policy identifier
/// is deliberately not in the signed bytes (a new policy version must not change signed bytes); it
/// is in every cache key and every `verify` call.
pub const FRAME_PREFIX: &[u8] = b"WOVEN-SIG/";


/// A message of type `T` in domain `domain`. Its signed bytes are
/// `FRAME_PREFIX || TYPE_TAG || "/v" || VERSION (decimal) || 0x00 || len(domain) (1 byte) || domain
/// || body`: unambiguous (the tag holds no `/`, the version ends at 0x00, the domain is
/// length-prefixed) and never starting with `{`, so no untagged JSON body equals one.
pub struct TypedMessage<T: MessageType> {
    domain: DomainTag,
    body: Vec<u8>,
    message_type: PhantomData<fn() -> T>,
}

// By hand: a derive would require `T` itself (a marker type) to be Clone, PartialEq and Debug.
impl<T: MessageType> Clone for TypedMessage<T> {
    fn clone(&self) -> Self {
        TypedMessage {
            domain: self.domain.clone(),
            body: self.body.clone(),
            message_type: PhantomData,
        }
    }
}

impl<T: MessageType> PartialEq for TypedMessage<T> {
    fn eq(&self, other: &Self) -> bool {
        self.domain == other.domain && self.body == other.body
    }
}

impl<T: MessageType> Eq for TypedMessage<T> {}

impl<T: MessageType> std::fmt::Debug for TypedMessage<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypedMessage")
            .field("type", &T::TYPE_TAG)
            .field("version", &T::VERSION)
            .field("domain", &self.domain)
            .field("body", &self.body)
            .finish()
    }
}

impl<T: MessageType> TypedMessage<T> {
    /// `None` if `T`'s type tag is malformed.
    pub fn new(domain: DomainTag, body: &[u8]) -> Option<TypedMessage<T>> {
        type_tag_is_valid(T::TYPE_TAG).then(|| TypedMessage {
            domain,
            body: body.to_vec(),
            message_type: PhantomData,
        })
    }

    pub fn domain(&self) -> &DomainTag {
        &self.domain
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The exact bytes that are signed and verified.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_PREFIX.len() + 48 + self.domain.0.len() + self.body.len());
        out.extend_from_slice(FRAME_PREFIX);
        out.extend_from_slice(T::TYPE_TAG.as_bytes());
        out.extend_from_slice(b"/v");
        out.extend_from_slice(T::VERSION.to_string().as_bytes());
        out.push(0);
        out.push(self.domain.0.len() as u8);
        out.extend_from_slice(&self.domain.0);
        out.extend_from_slice(&self.body);
        out
    }
}

/// Proof that `message` verified under `policy` with key `key`. Only this module constructs one.
#[must_use]
pub struct Verified<T: MessageType> {
    policy: Policy,
    key: [u8; 32],
    message: TypedMessage<T>,
}

impl<T: MessageType> std::fmt::Debug for Verified<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verified")
            .field("policy", &self.policy)
            .field("key", &self.key)
            .field("message", &self.message)
            .finish()
    }
}

impl<T: MessageType> Verified<T> {
    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn message(&self) -> &TypedMessage<T> {
        &self.message
    }

    pub fn into_message(self) -> TypedMessage<T> {
        self.message
    }
}

/// The key was admitted under `policy` (review M3-07 m-2).
fn key_policy(policy: Policy, key: &AdmittedKey) -> Result<(), Reason> {
    if key.policy_id != policy.id() { return Err(Reason::PolicyMismatch); } // guard:strict_key_policy
    Ok(())
}

/// THE verification entry point: `message` under `key` with signature `sig`, by `policy`.
pub fn verify<T: MessageType>(
    policy: Policy,
    key: &AdmittedKey,
    message: TypedMessage<T>,
    sig: &[u8],
) -> Result<Verified<T>, Reason> {
    key_policy(policy, key)?;
    match policy {
        Policy::Strict1 => check_signature(key, &message.signed_bytes(), sig)?,
    }
    Ok(Verified {
        policy,
        key: key.bytes,
        message,
    })
}

// ------------------------------------------------------------------------------ cache

fn length_prefixed(h: &mut Sha512, field: &[u8]) {
    h.update((field.len() as u64).to_be_bytes());
    h.update(field);
}

/// The cache key of a full verification (strict-policy.md section 8): SHA-512 over the
/// length-prefixed policy identifier, key bytes, signed message bytes and signature bytes, in that
/// order. Exact bytes, never a parsed form.
pub fn cache_key(policy_id: &str, key: &[u8], msg: &[u8], sig: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    length_prefixed(&mut h, policy_id.as_bytes()); // guard:strict_cache_policy
    length_prefixed(&mut h, key);
    length_prefixed(&mut h, msg);
    length_prefixed(&mut h, sig);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

/// A bounded cache of full successful verifications only. A rejection is never cached, and a
/// cache hit still needs the typed message (the key binds its signed bytes).
#[derive(Debug)]
pub struct VerificationCache {
    capacity: usize,
    entries: HashSet<[u8; 64]>,
}

impl VerificationCache {
    pub fn new(capacity: usize) -> VerificationCache {
        VerificationCache {
            capacity: capacity.max(1),
            entries: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn insert(&mut self, entry: [u8; 64]) {
        if self.entries.len() >= self.capacity {
            self.entries.clear();
        }
        self.entries.insert(entry);
    }
}

/// `verify` with a cache keyed by `(policy identifier, key, signed bytes, signature)`.
pub fn verify_cached<T: MessageType>(
    policy: Policy,
    cache: &mut VerificationCache,
    key: &AdmittedKey,
    message: TypedMessage<T>,
    sig: &[u8],
) -> Result<Verified<T>, Reason> {
    key_policy(policy, key)?;
    let entry = cache_key(policy.id(), &key.bytes, &message.signed_bytes(), sig);
    if cache.entries.contains(&entry) {
        return Ok(Verified {
            policy,
            key: key.bytes,
            message,
        });
    }
    let verified = verify(policy, key, message, sig)?;
    cache.insert(entry);
    Ok(verified)
}

// ------------------------------------------------------------------------------ conformance

/// Byte-level entry points for the differential tests (M3-10) ONLY: no typed message and no
/// `Verified` token. The no-bypass scan allows them in `src/bin/woven-strict-diff.rs` and the
/// `tests/strict_*.rs` files, nowhere else.
pub mod conformance {
    use super::{AdmittedKey, Reason};

    /// Every clause in the specification model's order over exact bytes.
    pub fn evaluate_bytes(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Reason> {
        super::evaluate(key, msg, sig)
    }

    /// The text layer, then the byte clauses (`spec.verify_spec_text`). Texts are UTF-8 bytes;
    /// bytes that are not UTF-8 are not text and are malformed.
    pub fn evaluate_text(key_text: &[u8], msg: &[u8], sig_text: &[u8]) -> Result<(), Reason> {
        let key = std::str::from_utf8(key_text)
            .map_err(|_| Reason::HexKeyMalformed)
            .and_then(super::parse_key_hex)?;
        let sig = std::str::from_utf8(sig_text)
            .map_err(|_| Reason::HexSigMalformed)
            .and_then(super::parse_signature_hex)?;
        super::evaluate(&key, msg, &sig)
    }

    /// The production path (`verify`'s signature clauses) over exact message bytes.
    pub fn verify_admitted_bytes(key: &AdmittedKey, msg: &[u8], sig: &[u8]) -> Result<(), Reason> {
        super::check_signature(key, msg, sig)
    }
}
