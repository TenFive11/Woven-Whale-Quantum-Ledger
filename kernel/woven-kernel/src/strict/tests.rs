//! Direct per-clause tests of the strict boundary (M3-07). Each failure message names the clause's
//! reason as `VIOLATION:strict:<REASON>` (or `VIOLATION:strict_cache:...`), which the planted-fault
//! runner `kernel/mutants/run_strict_faults.py` looks for. The R-subgroup, canonicality and
//! negative-zero clauses are masked at the corpus verdict (strict-policy.md section 9), so each is
//! tested here on the clause itself and at its reason, independent of the equation's form.
//!
//! Test points are built with curve25519-dalek's own constants and operators (`EIGHT_TORSION`,
//! `ED25519_BASEPOINT_POINT`, `+`, `*`): library arithmetic in test code, none written here.

use super::*;
use crate::crypto::{public_key, sign};
use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};

fn fail<T: std::fmt::Debug>(got: &Result<T, Reason>, want: Reason, what: &str) -> String {
    format!("VIOLATION:strict:{} {what}: got {got:?}", want.code())
}

#[track_caller]
fn expect_reason<T: std::fmt::Debug>(got: Result<T, Reason>, want: Reason, what: &str) {
    assert!(matches!(got, Err(r) if r == want), "{}", fail(&got, want, what));
}

#[track_caller]
fn expect_pass<T: std::fmt::Debug>(got: Result<T, Reason>, tag: Reason, what: &str) {
    assert!(got.is_ok(), "VIOLATION:strict:{} {what}: rejected {got:?}", tag.code());
}

fn seed(i: u8) -> [u8; 32] {
    [i; 32]
}

/// An honest (key, signature) for `msg`.
fn honest(i: u8, msg: &[u8]) -> ([u8; 32], [u8; 64]) {
    (public_key(&seed(i)), sign(&seed(i), msg))
}

fn with_sign(y: [u8; 32], sign: bool) -> [u8; 32] {
    let mut e = y;
    e[31] = (e[31] & 0x7f) | if sign { 0x80 } else { 0 };
    e
}

/// The y field p + d (d = 0 to 18), little-endian: every 255-bit y field >= p.
fn p_plus(d: u8) -> [u8; 32] {
    let mut y = P_LE;
    y[0] += d;
    y
}

fn point(scalar: u64) -> EdwardsPoint {
    ED25519_BASEPOINT_POINT * Scalar::from(scalar)
}

fn enc(p: &EdwardsPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

fn sig_of(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(r);
    sig[32..].copy_from_slice(s);
    sig
}

/// L, little-endian.
const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn le_add(a: [u8; 32], d: u8) -> [u8; 32] {
    let mut out = a;
    let mut carry = d as u16;
    for b in out.iter_mut() {
        let v = *b as u16 + carry;
        *b = v as u8;
        carry = v >> 8;
    }
    out
}

const MSG: &[u8] = b"woven strict boundary test message";

// ------------------------------------------------------------------------------ the tables

#[test]
fn reason_codes_and_clause_order_are_the_models() {
    let codes: Vec<&str> = Reason::ALL.iter().map(|r| r.code()).collect();
    assert_eq!(
        codes,
        [
            "KEY_LENGTH", "SIG_LENGTH", "A_Y_OUT_OF_RANGE", "A_NOT_ON_CURVE", "A_NEGATIVE_ZERO",
            "A_REENCODING_MISMATCH", "R_Y_OUT_OF_RANGE", "R_NOT_ON_CURVE", "R_NEGATIVE_ZERO",
            "R_REENCODING_MISMATCH", "S_OUT_OF_RANGE", "A_IDENTITY", "R_IDENTITY", "A_NOT_PRIME_ORDER",
            "R_NOT_PRIME_ORDER", "EQUATION", "HEX_KEY_MALFORMED", "HEX_SIG_MALFORMED",
        ]
    );
    let order: Vec<Reason> = CLAUSES.iter().map(|(_, r)| *r).collect();
    assert_eq!(order, Reason::ALL[..16].to_vec());
    assert_eq!(Policy::Strict1.id(), "WOVEN-ED25519-STRICT-1");
}

#[test]
fn honest_signatures_pass_both_paths() {
    for i in 1..=8u8 {
        let msg = [i; 40];
        let (key, sig) = honest(i, &msg);
        expect_pass(evaluate(&key, &msg, &sig), Reason::Equation, "honest signature, conformance path");
        let admitted = admit_public_key(&key).expect("an honest key is admitted");
        expect_pass(check_signature(&admitted, &msg, &sig), Reason::Equation, "honest signature, production path");
    }
}

// ------------------------------------------------------------------------------ clauses 1 and 2

#[test]
fn key_length_clause() {
    let (key, sig) = honest(1, MSG);
    for n in [0usize, 31, 33, 64] {
        let mut k = key.to_vec();
        k.resize(n, 0);
        expect_reason(key_length(&k), Reason::KeyLength, "key_length clause");
        expect_reason(evaluate(&k, MSG, &sig), Reason::KeyLength, "key of the wrong length");
        expect_reason(admit_public_key(&k), Reason::KeyLength, "admission of a key of the wrong length");
    }
    // A valid key with a trailing byte: a length-less verifier would hash 32 bytes and accept.
    let mut longer = key.to_vec();
    longer.push(0);
    expect_reason(evaluate(&longer, MSG, &sig), Reason::KeyLength, "33-byte key with a valid prefix");
}

#[test]
fn sig_length_clause() {
    let (key, sig) = honest(2, MSG);
    let admitted = admit_public_key(&key).unwrap();
    for n in [0usize, 63, 65, 128] {
        let mut s = sig.to_vec();
        s.resize(n, 0);
        expect_reason(sig_length(&s), Reason::SigLength, "sig_length clause");
        expect_reason(evaluate(&key, MSG, &s), Reason::SigLength, "signature of the wrong length");
        expect_reason(check_signature(&admitted, MSG, &s), Reason::SigLength, "production signature length");
    }
    let mut longer = sig.to_vec();
    longer.push(0);
    expect_reason(evaluate(&key, MSG, &longer), Reason::SigLength, "65-byte signature with a valid prefix");
}

// ------------------------------------------------------------------------------ canonicality

#[test]
fn y_range_clause_for_a_and_r() {
    let (key, sig) = honest(3, MSG);
    let (_, s_enc) = split_signature(&sig);
    for d in 0..=18u8 {
        for sign in [false, true] {
            let e = with_sign(p_plus(d), sign);
            assert!(y_out_of_range(&e), "VIOLATION:strict:A_Y_OUT_OF_RANGE y = p + {d}");
            expect_reason(decode_point(&e, Side::A), Reason::AYOutOfRange, "A with y >= p");
            expect_reason(decode_point(&e, Side::R), Reason::RYOutOfRange, "R with y >= p");
            expect_reason(admit_public_key(&e), Reason::AYOutOfRange, "admission of A with y >= p");
            expect_reason(evaluate(&e, MSG, &sig), Reason::AYOutOfRange, "verify with A y >= p");
            expect_reason(evaluate(&key, MSG, &sig_of(&e, &s_enc)), Reason::RYOutOfRange, "verify with R y >= p");
        }
    }
    // The largest in-range field, p - 1 (the order-2 point), passes this clause.
    assert!(!y_out_of_range(&Y_P_MINUS_ONE), "VIOLATION:strict:A_Y_OUT_OF_RANGE p - 1 rejected");
    assert!(!y_out_of_range(&key), "VIOLATION:strict:A_Y_OUT_OF_RANGE honest key rejected");
}

#[test]
fn y_range_is_decided_before_decoding() {
    // y = p + d that does not decode: the y-range reason comes first, as in the model.
    let mut undecodable = 0;
    for d in 0..=18u8 {
        let e = p_plus(d);
        if CompressedEdwardsY(e).decompress().is_none() {
            undecodable += 1;
            expect_reason(decode_point(&e, Side::A), Reason::AYOutOfRange, "undecodable y >= p");
        }
    }
    assert!(undecodable > 0, "no undecodable y >= p found");
}

#[test]
fn reencoding_clause_backs_up_the_range_clause() {
    // With y >= p that decodes, the library's re-encoding reduces y: it differs from the input.
    let mut checked = 0;
    for d in 0..=18u8 {
        let e = p_plus(d);
        if let Some(p) = CompressedEdwardsY(e).decompress() {
            checked += 1;
            assert_ne!(p.compress().to_bytes(), e, "VIOLATION:strict:A_REENCODING_MISMATCH y = p + {d}");
        }
    }
    assert!(checked > 0);
    // And the honest key re-encodes to itself.
    let (key, _) = honest(4, MSG);
    assert_eq!(CompressedEdwardsY(key).decompress().unwrap().compress().to_bytes(), key);
}

#[test]
fn not_on_curve_clause() {
    let (key, sig) = honest(5, MSG);
    let (_, s_enc) = split_signature(&sig);
    let mut found = 0;
    for y0 in 2..200u8 {
        let mut e = [0u8; 32];
        e[0] = y0;
        if CompressedEdwardsY(e).decompress().is_none() {
            found += 1;
            expect_reason(decode_point(&e, Side::A), Reason::ANotOnCurve, "A not on the curve");
            expect_reason(evaluate(&e, MSG, &sig), Reason::ANotOnCurve, "verify with A not on the curve");
            expect_reason(evaluate(&key, MSG, &sig_of(&e, &s_enc)), Reason::RNotOnCurve, "verify with R not on the curve");
        }
    }
    assert!(found > 10);
}

#[test]
fn on_curve_clause_alone() {
    // Clause 4/8 on the clause itself: an encoding with no x is rejected, a decodable one is not.
    let mut found = 0;
    for y0 in 2..200u8 {
        let mut e = [0u8; 32];
        e[0] = y0;
        if CompressedEdwardsY(e).decompress().is_none() {
            found += 1;
            expect_reason(on_curve_clause(&e, Side::A), Reason::ANotOnCurve, "on_curve clause, A");
            expect_reason(on_curve_clause(&e, Side::R), Reason::RNotOnCurve, "on_curve clause, R");
        }
    }
    assert!(found > 10);
    let (key, _) = honest(21, MSG);
    expect_pass(on_curve_clause(&key, Side::A), Reason::ANotOnCurve, "decodable key");
}

#[test]
fn reencoding_clause_alone() {
    // Clause 6/10 on the clause itself (review M3-07 m-1). Through the decoder it never fires
    // first; here it gets a decoded point and an encoding that is not its canonical one: y >= p
    // reduced by the library, and a negative-zero encoding.
    let mut checked = 0;
    for d in 0..=18u8 {
        let e = p_plus(d);
        if let Some(p) = CompressedEdwardsY(e).decompress() {
            checked += 1;
            expect_reason(reencoding_clause(&p, &e, Side::A), Reason::AReencodingMismatch, "re-encoding, A y >= p");
            expect_reason(reencoding_clause(&p, &e, Side::R), Reason::RReencodingMismatch, "re-encoding, R y >= p");
        }
    }
    assert!(checked > 0);
    let neg = with_sign(Y_ONE, true);
    let p = CompressedEdwardsY(neg).decompress().unwrap();
    expect_reason(reencoding_clause(&p, &neg, Side::A), Reason::AReencodingMismatch, "re-encoding, negative zero");
    let (key, _) = honest(22, MSG);
    let p = CompressedEdwardsY(key).decompress().unwrap();
    expect_pass(reencoding_clause(&p, &key, Side::A), Reason::AReencodingMismatch, "canonical key");
}

#[test]
fn negative_zero_clause_for_a_and_r() {
    let (key, sig) = honest(6, MSG);
    let (_, s_enc) = split_signature(&sig);
    for y in [Y_ONE, Y_P_MINUS_ONE] {
        let e = with_sign(y, true);
        assert!(negative_zero(&e), "VIOLATION:strict:A_NEGATIVE_ZERO clause misses y = {:02x}", y[0]);
        expect_reason(decode_point(&e, Side::A), Reason::ANegativeZero, "A negative zero");
        expect_reason(decode_point(&e, Side::R), Reason::RNegativeZero, "R negative zero");
        expect_reason(admit_public_key(&e), Reason::ANegativeZero, "admission of a negative-zero A");
        expect_reason(evaluate(&e, MSG, &sig), Reason::ANegativeZero, "verify with a negative-zero A");
        expect_reason(evaluate(&key, MSG, &sig_of(&e, &s_enc)), Reason::RNegativeZero, "verify with a negative-zero R");
        // The positive-zero encodings pass the clause (and fail later, as identity or small order).
        assert!(!negative_zero(&y), "VIOLATION:strict:A_NEGATIVE_ZERO positive zero flagged");
    }
    // x != 0 with either sign bit is not negative zero.
    assert!(!negative_zero(&with_sign(key, true)) && !negative_zero(&with_sign(key, false)));
}

#[test]
fn negative_zero_encodings_are_exactly_the_x_zero_points() {
    // The library decodes y = 1 and y = p - 1 to the points with x = 0: the identity and the
    // order-2 torsion point, whatever the sign bit.
    assert_eq!(CompressedEdwardsY(with_sign(Y_ONE, true)).decompress(), Some(EIGHT_TORSION[0]));
    assert_eq!(CompressedEdwardsY(with_sign(Y_P_MINUS_ONE, true)).decompress(), Some(EIGHT_TORSION[4]));
    assert_eq!(enc(&EIGHT_TORSION[0]), Y_ONE);
    assert_eq!(enc(&EIGHT_TORSION[4]), Y_P_MINUS_ONE);
}

// ------------------------------------------------------------------------------ clause 11

#[test]
fn s_range_clause() {
    let (key, sig) = honest(7, MSG);
    let admitted = admit_public_key(&key).unwrap();
    let (r_enc, _) = split_signature(&sig);
    let mut high = [0u8; 32];
    high[31] = 0x80;
    for s in [L_LE, le_add(L_LE, 1), le_add(L_LE, 200), high, [0xff; 32]] {
        expect_reason(s_range(&s), Reason::SOutOfRange, "s_range clause");
        expect_reason(evaluate(&key, MSG, &sig_of(&r_enc, &s)), Reason::SOutOfRange, "verify with S >= L");
        expect_reason(check_signature(&admitted, MSG, &sig_of(&r_enc, &s)), Reason::SOutOfRange, "production S >= L");
    }
    // S + L: the same S modulo L, the classic malleability vector (S < L < 2^253: no carry out).
    let (_, s_enc) = split_signature(&sig);
    let mut s_plus_l = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = s_enc[i] as u16 + L_LE[i] as u16 + carry;
        s_plus_l[i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    expect_reason(evaluate(&key, MSG, &sig_of(&r_enc, &s_plus_l)), Reason::SOutOfRange, "S + L");
    // 0 and L - 1 reach the equation (strict-policy.md section 2).
    let mut l_minus_1 = L_LE;
    l_minus_1[0] -= 1;
    for s in [[0u8; 32], l_minus_1] {
        expect_pass(s_range(&s), Reason::SOutOfRange, "S in range");
        expect_reason(evaluate(&key, MSG, &sig_of(&r_enc, &s)), Reason::Equation, "S in range, wrong S");
    }
}

// ------------------------------------------------------------------------------ clauses 12 and 13

#[test]
fn a_identity_clause() {
    let identity = Y_ONE;
    expect_reason(a_not_identity(&EIGHT_TORSION[0]), Reason::AIdentity, "a_not_identity clause");
    expect_pass(a_not_identity(&point(9)), Reason::AIdentity, "prime-order A");
    expect_reason(admit_public_key(&identity), Reason::AIdentity, "admission of the identity key");
    // The message-independent forgery: A = O, R = O, S = 0 (and R = [r]B, S = r).
    let zero = [0u8; 32];
    expect_reason(evaluate(&identity, MSG, &sig_of(&identity, &zero)), Reason::AIdentity, "A = O, R = O, S = 0");
    let r = Scalar::from(12345u64);
    let forged = sig_of(&enc(&(ED25519_BASEPOINT_POINT * r)), &r.to_bytes());
    for msg in [&b""[..], MSG, b"another message"] {
        expect_reason(evaluate(&identity, msg, &forged), Reason::AIdentity, "identity key, one signature for every message");
    }
}

#[test]
fn r_identity_clause() {
    let (key, sig) = honest(8, MSG);
    let admitted = admit_public_key(&key).unwrap();
    let (_, s_enc) = split_signature(&sig);
    expect_reason(r_not_identity(&EIGHT_TORSION[0]), Reason::RIdentity, "r_not_identity clause");
    expect_pass(r_not_identity(&point(11)), Reason::RIdentity, "prime-order R");
    let bad = sig_of(&Y_ONE, &s_enc);
    expect_reason(evaluate(&key, MSG, &bad), Reason::RIdentity, "verify with R = O");
    expect_reason(check_signature(&admitted, MSG, &bad), Reason::RIdentity, "production R = O");
}

// ------------------------------------------------------------------------------ clauses 14 and 15

#[test]
fn a_subgroup_clause() {
    let (_, sig) = honest(9, MSG);
    for (i, t) in EIGHT_TORSION.iter().enumerate().skip(1) {
        let small = *t;
        let mixed = point(7) + t;
        for (what, p) in [("small-order A", small), ("mixed-order A", mixed)] {
            expect_reason(a_prime_order(&p), Reason::ANotPrimeOrder, &format!("a_prime_order clause, {what} T{i}"));
            expect_reason(admit_public_key(&enc(&p)), Reason::ANotPrimeOrder, &format!("admission, {what} T{i}"));
            expect_reason(evaluate(&enc(&p), MSG, &sig), Reason::ANotPrimeOrder, &format!("verify, {what} T{i}"));
        }
    }
    expect_pass(a_prime_order(&point(7)), Reason::ANotPrimeOrder, "prime-order A");
}

#[test]
fn a_subgroup_clause_rejects_a_mixed_order_key_that_verify_strict_accepts() {
    // A = [a]B + T4 (order 2 component). For a message whose k is even, [k]T4 = O, so the
    // cofactorless equation holds with R = [r]B, S = r + k a: verify_strict alone accepts.
    let a = Scalar::from(1234567u64);
    let big_a = ED25519_BASEPOINT_POINT * a + EIGHT_TORSION[4];
    let a_enc = enc(&big_a);
    let r = Scalar::from(7654321u64);
    let r_enc = enc(&(ED25519_BASEPOINT_POINT * r));
    let mut accepted_by_library = 0;
    for n in 0..64u8 {
        let msg = [n; 8];
        let mut h = Sha512::new();
        h.update(r_enc);
        h.update(a_enc);
        h.update(msg);
        let k = Scalar::from_hash(h);
        if k.to_bytes()[0] & 1 != 0 {
            continue;
        }
        let sig = sig_of(&r_enc, &(r + k * a).to_bytes());
        let vk = VerifyingKey::from_bytes(&a_enc).unwrap();
        if vk.verify_strict(&msg, &Signature::from_bytes(&sig)).is_ok() {
            accepted_by_library += 1;
            expect_reason(evaluate(&a_enc, &msg, &sig), Reason::ANotPrimeOrder, "mixed-order A that verify_strict accepts");
        }
    }
    assert!(accepted_by_library > 0, "no mixed-order fixture found that verify_strict accepts");
}

#[test]
fn r_subgroup_clause() {
    // Direct test of clause 15 on the clause itself: masked at the corpus verdict under a
    // cofactorless equation, so it must not depend on the equation clause at all.
    for (i, t) in EIGHT_TORSION.iter().enumerate().skip(1) {
        let small = *t;
        let mixed = point(13) + t;
        for (what, p) in [("small-order R", small), ("mixed-order R", mixed)] {
            expect_reason(r_prime_order(&p), Reason::RNotPrimeOrder, &format!("r_prime_order clause, {what} T{i}"));
        }
    }
    expect_pass(r_prime_order(&point(13)), Reason::RNotPrimeOrder, "prime-order R");
}

#[test]
fn r_subgroup_clause_is_reported_before_the_equation() {
    // An honest signature with R replaced by R + T_i: canonical, in range, not the identity, A
    // admitted. The reason must be clause 15's, not the equation's.
    let (key, sig) = honest(10, MSG);
    let admitted = admit_public_key(&key).unwrap();
    let (r_enc, s_enc) = split_signature(&sig);
    let r = CompressedEdwardsY(r_enc).decompress().unwrap();
    for (i, t) in EIGHT_TORSION.iter().enumerate().skip(1) {
        let bad = sig_of(&enc(&(r + t)), &s_enc);
        expect_reason(evaluate(&key, MSG, &bad), Reason::RNotPrimeOrder, &format!("mixed-order R = R + T{i}"));
        expect_reason(check_signature(&admitted, MSG, &bad), Reason::RNotPrimeOrder, &format!("production, R + T{i}"));
    }
}

#[test]
fn r_subgroup_clause_sees_what_verify_strict_does_not() {
    // R + T1 has an order-8 component but is not of small order, so verify_strict's own R check
    // (is_small_order) passes it; clause 15 rejects it, before the equation.
    let (key, sig) = honest(11, MSG);
    let (r_enc, s_enc) = split_signature(&sig);
    let r = CompressedEdwardsY(r_enc).decompress().unwrap();
    let shifted = r + EIGHT_TORSION[1];
    assert!(!shifted.is_small_order());
    expect_reason(evaluate(&key, MSG, &sig_of(&enc(&shifted), &s_enc)), Reason::RNotPrimeOrder, "R with an order-8 component");
}

// ------------------------------------------------------------------------------ clause 16

#[test]
fn equation_clause() {
    let (key, sig) = honest(12, MSG);
    let admitted = admit_public_key(&key).unwrap();
    let vk = VerifyingKey::from_bytes(&key).unwrap();
    expect_pass(equation(&vk, MSG, &sig), Reason::Equation, "honest equation");
    expect_reason(equation(&vk, b"another message", &sig), Reason::Equation, "equation clause, wrong message");
    expect_reason(evaluate(&key, b"another message", &sig), Reason::Equation, "verify, wrong message");
    expect_reason(check_signature(&admitted, b"another message", &sig), Reason::Equation, "production, wrong message");
    let (other, _) = honest(13, MSG);
    expect_reason(evaluate(&other, MSG, &sig), Reason::Equation, "verify, wrong key");
    for byte in [0usize, 31, 32, 63] {
        let mut flipped = sig;
        flipped[byte] ^= 0x01;
        let got = evaluate(&key, MSG, &flipped);
        assert!(got.is_err(), "VIOLATION:strict:EQUATION bit flip in byte {byte} accepted");
    }
}

// ------------------------------------------------------------------------------ text layer

#[test]
fn hex_fields() {
    let (key, sig) = honest(14, MSG);
    let key_hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let sig_hex: String = sig.iter().map(|b| format!("{b:02X}")).collect();
    assert_eq!(parse_key_hex(&key_hex), Ok(key.to_vec()));
    assert_eq!(parse_signature_hex(&sig_hex), Ok(sig.to_vec()));
    for bad in [
        String::new(),
        format!("0x{key_hex}"),
        format!(" {key_hex}"),
        format!("{key_hex}\n"),
        key_hex[..63].to_string(),
        format!("{key_hex}00"),
        format!("+{}", &key_hex[1..]),
        format!("{}g", &key_hex[..63]),
        format!("\u{ff10}{}", &key_hex[1..]),
    ] {
        expect_reason(parse_key_hex(&bad), Reason::HexKeyMalformed, "malformed key hex");
    }
    expect_reason(parse_signature_hex(&sig_hex[1..]), Reason::HexSigMalformed, "malformed signature hex");
    expect_reason(conformance::evaluate_text(&[0xff; 64], MSG, sig_hex.as_bytes()), Reason::HexKeyMalformed, "non-UTF-8 key text");
    expect_reason(conformance::evaluate_text(key_hex.as_bytes(), MSG, &[0xff; 128]), Reason::HexSigMalformed, "non-UTF-8 signature text");
    expect_pass(conformance::evaluate_text(key_hex.as_bytes(), MSG, sig_hex.as_bytes()), Reason::Equation, "hex text");
}

// ------------------------------------------------------------------------------ typed messages

// The registry's test-only types (`message_types!` in mod.rs).
use super::{TestProposal as Proposal, TestVote as Vote, TestVoteV2 as VoteV2};

fn domain(d: &[u8]) -> DomainTag {
    DomainTag::new(d).unwrap()
}

#[test]
fn typed_messages_bind_type_version_and_domain() {
    let body = b"{\"height\":1}";
    let vote = TypedMessage::<Vote>::new(domain(b"roster-a"), body).unwrap();
    let bytes = vote.signed_bytes();
    assert_eq!(&bytes[..FRAME_PREFIX.len()], FRAME_PREFIX);
    assert_ne!(bytes[0], b'{');
    assert!(bytes.ends_with(body));
    let others = [
        TypedMessage::<VoteV2>::new(domain(b"roster-a"), body).unwrap().signed_bytes(),
        TypedMessage::<Proposal>::new(domain(b"roster-a"), body).unwrap().signed_bytes(),
        TypedMessage::<Vote>::new(domain(b"roster-b"), body).unwrap().signed_bytes(),
        // A domain/body boundary shift: the length prefix keeps them apart.
        TypedMessage::<Vote>::new(domain(b"roster-a{"), &body[1..]).unwrap().signed_bytes(),
    ];
    for o in &others {
        assert_ne!(&bytes, o, "two typed messages share signed bytes");
    }
    assert!(!type_tag_is_valid("VOTE/v1") && !type_tag_is_valid("") && !type_tag_is_valid("vote"));
    assert!(DomainTag::new(b"").is_none() && DomainTag::new(&[0u8; 256]).is_none());
}

#[test]
fn verify_returns_the_typed_message_and_rejects_cross_type_replay() {
    let vote = TypedMessage::<Vote>::new(domain(b"roster-a"), b"body").unwrap();
    let sig = sign(&seed(15), &vote.signed_bytes());
    let key = admit_public_key(&public_key(&seed(15))).unwrap();
    let verified = verify(Policy::Strict1, &key, vote.clone(), &sig).expect("typed vote verifies");
    assert_eq!(verified.message(), &vote);
    assert_eq!(verified.policy(), Policy::Strict1);
    assert_eq!(verified.key_bytes(), key.as_bytes());
    // The same signature as a proposal, another version or another domain: rejected.
    let p = TypedMessage::<Proposal>::new(domain(b"roster-a"), b"body").unwrap();
    expect_reason(verify(Policy::Strict1, &key, p, &sig), Reason::Equation, "vote signature replayed as a proposal");
    let v2 = TypedMessage::<VoteV2>::new(domain(b"roster-a"), b"body").unwrap();
    expect_reason(verify(Policy::Strict1, &key, v2, &sig), Reason::Equation, "vote v1 signature as v2");
    let other = TypedMessage::<Vote>::new(domain(b"roster-b"), b"body").unwrap();
    expect_reason(verify(Policy::Strict1, &key, other, &sig), Reason::Equation, "vote replayed in another domain");
    // A signature over the bare body (untagged) does not verify as a typed message.
    let bare = sign(&seed(15), b"body");
    let again = TypedMessage::<Vote>::new(domain(b"roster-a"), b"body").unwrap();
    expect_reason(verify(Policy::Strict1, &key, again, &bare), Reason::Equation, "untagged signature");
}

// ------------------------------------------------------------------------------ cache

#[test]
fn cache_key_binds_the_policy_identifier() {
    let (k, m, s) = (&[1u8; 32][..], &b"m"[..], &[2u8; 64][..]);
    let strict1 = cache_key(POLICY_ID, k, m, s);
    for other in ["WOVEN-ED25519-STRICT-2", "LEGACY-RFC8032", ""] {
        assert_ne!(strict1, cache_key(other, k, m, s), "VIOLATION:strict_cache:policy_unbound {other:?}");
    }
}

#[test]
fn cache_serves_nothing_recorded_under_another_policy() {
    // An entry recorded under another policy identifier for an input STRICT-1 rejects must not
    // make STRICT-1 accept it.
    let vote = TypedMessage::<Vote>::new(domain(b"roster-a"), b"cached").unwrap();
    let key = admit_public_key(&public_key(&seed(16))).unwrap();
    let bad_sig = sign(&seed(17), &vote.signed_bytes());
    let mut cache = VerificationCache::new(16);
    cache.insert(cache_key("WOVEN-ED25519-STRICT-2", key.as_bytes(), &vote.signed_bytes(), &bad_sig));
    let got = verify_cached(Policy::Strict1, &mut cache, &key, vote, &bad_sig).map(|_| ());
    assert!(
        matches!(got, Err(Reason::Equation)),
        "VIOLATION:strict_cache:policy_unbound a STRICT-2 entry served STRICT-1: {got:?}"
    );
}

#[test]
fn cache_key_binds_every_field_unambiguously() {
    let base = cache_key(POLICY_ID, b"kk", b"mm", b"ss");
    for (k, m, s) in [
        (&b"kkm"[..], &b"m"[..], &b"ss"[..]),
        (&b"kk"[..], &b"mms"[..], &b"s"[..]),
        (&b"k"[..], &b"kmm"[..], &b"ss"[..]),
        (&b"kk"[..], &b"mm"[..], &b"st"[..]),
    ] {
        assert_ne!(base, cache_key(POLICY_ID, k, m, s), "VIOLATION:strict_cache:ambiguous");
    }
    assert_ne!(cache_key("WOVEN-ED25519-STRICT-1k", b"k", b"mm", b"ss"), base);
}

#[test]
fn cache_holds_only_full_successes_and_is_bounded() {
    let key = admit_public_key(&public_key(&seed(18))).unwrap();
    let mut cache = VerificationCache::new(2);
    let msgs: Vec<TypedMessage<Vote>> = (0..3u8)
        .map(|i| TypedMessage::<Vote>::new(domain(b"roster-a"), &[i]).unwrap())
        .collect();
    let bad = [0u8; 64];
    assert!(verify_cached(Policy::Strict1, &mut cache, &key, msgs[0].clone(), &bad).is_err());
    assert!(cache.is_empty(), "a rejection was cached");
    for m in &msgs {
        let sig = sign(&seed(18), &m.signed_bytes());
        let first = verify_cached(Policy::Strict1, &mut cache, &key, m.clone(), &sig).expect("verifies");
        assert_eq!(first.message(), m);
        let again = verify_cached(Policy::Strict1, &mut cache, &key, m.clone(), &sig).expect("cache hit");
        assert_eq!(again.message(), m);
        assert!(cache.len() <= 2);
    }
    // A hit for one message never serves another message, key or signature.
    let sig0 = sign(&seed(18), &msgs[0].signed_bytes());
    assert!(verify_cached(Policy::Strict1, &mut cache, &key, msgs[1].clone(), &sig0).is_err());
    let other = admit_public_key(&public_key(&seed(19))).unwrap();
    assert!(verify_cached(Policy::Strict1, &mut cache, &other, msgs[0].clone(), &sig0).is_err());
}

// ------------------------------------------------------------------------------ policy binding

#[test]
fn verify_rejects_a_key_admitted_under_another_policy() {
    // Review M3-07 m-2. A key admitted under another policy identifier (here a future STRICT-2,
    // built directly because `Policy` has one variant) must not verify under STRICT-1, with or
    // without a cache entry.
    let vote = TypedMessage::<Vote>::new(domain(b"roster-a"), b"policy-bound").unwrap();
    let sig = sign(&seed(20), &vote.signed_bytes());
    let mut key = admit_public_key(&public_key(&seed(20))).unwrap();
    assert_eq!(key.policy_id(), POLICY_ID);
    expect_pass(verify(Policy::Strict1, &key, vote.clone(), &sig), Reason::PolicyMismatch, "same policy");
    key.policy_id = "WOVEN-ED25519-STRICT-2";
    expect_reason(verify(Policy::Strict1, &key, vote.clone(), &sig), Reason::PolicyMismatch, "key admitted under STRICT-2");
    let mut cache = VerificationCache::new(4);
    cache.insert(cache_key(POLICY_ID, key.as_bytes(), &vote.signed_bytes(), &sig));
    expect_reason(verify_cached(Policy::Strict1, &mut cache, &key, vote, &sig), Reason::PolicyMismatch, "cached, key admitted under STRICT-2");
    assert!(!Reason::ALL.contains(&Reason::PolicyMismatch), "POLICY_MISMATCH is not a predicate reason");
}

// ------------------------------------------------------------------------------ registry (m-3)

#[test]
fn registry_pairs_are_unique_and_tags_valid() {
    assert!(registry_is_valid(MESSAGE_TYPES));
    assert_eq!(MESSAGE_TYPES, &[("VOTE", 1), ("VOTE", 2), ("PROPOSAL", 1)]);
    // Negative controls for the const assertion's predicate.
    assert!(!registry_is_valid(&[("VOTE", 1), ("PROPOSAL", 1), ("VOTE", 1)]), "VIOLATION:strict_message_type:duplicate");
    assert!(!registry_is_valid(&[("VOTE/v1", 1)]));
    assert!(!registry_is_valid(&[("", 1)]));
    assert!(registry_is_valid(&[("VOTE", 1), ("VOTE", 2), ("VOTES", 1)]));
    assert!(!type_tag_is_valid(&"A".repeat(33)) && type_tag_is_valid(&"A".repeat(32)));
}
