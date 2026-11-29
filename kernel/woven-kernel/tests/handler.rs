//! The handler split: `advance()` is `classify` -> `store_rule` -> `receipt`, on every M1 vector and
//! on seeded mutations of the hand-written ones; plus the PING, QUERY and SEED pieces the witness
//! executable answers itself.

use std::path::PathBuf;
use woven_kernel::pyjson::{loads, PyInt, PyStr, Value};
use woven_kernel::witness::advance::{advance, read_request, Outcome, Step, Watermark, WitnessConfig};
use woven_kernel::witness::handler::{
    classify, fields_watermark, ping_line, query_receipt, receipt, refusal_line, store_rule, Request, Store,
    UNAUTHORIZED_PIN_LINE,
};

// ---- the composition the witness executable performs ------------------------------------------

fn nothing(outcome: Outcome, prior: Option<&Watermark>) -> Step {
    Step { outcome, watermark_after: prior.cloned(), signed_body: None, signature: None, response_line: None }
}

fn refused(code: &'static str, prior: Option<&Watermark>) -> Step {
    Step { response_line: Some(refusal_line(code)), ..nothing(Outcome::Refusal(code), prior) }
}

fn composed(cfg: &WitnessConfig, prior: Option<&Watermark>, data: &[u8]) -> Step {
    match classify(cfg, read_request(data)) {
        Request::Silence => nothing(Outcome::Silence, prior),
        Request::Excluded => nothing(Outcome::Excluded("depth_cap"), prior),
        Request::Refusal(code) => refused(code, prior),
        Request::Ping | Request::Query => nothing(Outcome::OutOfScope, prior),
        Request::SeedOp => refused("unknown_op", prior),
        Request::Advance(f) => match store_rule(prior, &f) {
            Err(code) => refused(code, prior),
            Ok(Store::Write) => receipt(cfg, fields_watermark(&f)),
            Ok(Store::Replay) => receipt(cfg, prior.expect("a replay has a prior watermark").clone()),
        },
    }
}

// ---- a small reader for the M1 vector format (M1 design §5.5) ---------------------------------

struct Vector {
    id: String,
    cfg: WitnessConfig,
    initial: Option<Watermark>,
    requests: Vec<Vec<u8>>,
}

fn text(s: &PyStr) -> String {
    s.0.iter().map(|&c| char::from_u32(c).expect("no surrogate in a vector's ids")).collect()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a PyStr {
    match v.get(key) {
        Some(Value::Str(s)) => s,
        other => panic!("{key}: {other:?}"),
    }
}

fn i(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Int(PyInt::Small(n))) => *n,
        other => panic!("{key}: {other:?}"),
    }
}

fn unhex(h: &str) -> Vec<u8> {
    assert!(h.len().is_multiple_of(2));
    (0..h.len()).step_by(2).map(|k| u8::from_str_radix(&h[k..k + 2], 16).expect("hex")).collect()
}

fn unb64(t: &str) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in t.as_bytes() {
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | A.iter().position(|&a| a == c).expect("base64") as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn vector(line: &str) -> Vector {
    let v = loads(line).expect("a vector line is JSON");
    let seed: [u8; 32] = unhex(&text(s(&v, "seed_hex"))).try_into().expect("32-byte seed");
    let cfg = WitnessConfig::new(s(&v, "witness_id").clone(), &text(s(&v, "bound_key_id")), seed).expect("config");
    let initial = match v.get("initial") {
        Some(Value::Null) => None,
        Some(o @ Value::Object(_)) => Some(Watermark {
            height: i(o, "height"),
            max_seq: i(o, "max_seq"),
            max_round: i(o, "max_round"),
            lock_round: i(o, "lock_round"),
            lock_val: s(o, "lock_val").clone(),
            op_digest: text(s(o, "op_digest")),
        }),
        other => panic!("initial: {other:?}"),
    };
    let Some(Value::Array(steps)) = v.get("steps") else { panic!("steps") };
    let requests = steps.iter().map(|st| unb64(&text(s(st, "request_b64")))).collect();
    Vector { id: text(s(&v, "id")), cfg, initial, requests }
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../verification/kernel_parity/vectors")
}

fn load(path: &std::path::Path) -> Vec<Vector> {
    let body = std::fs::read_to_string(path).expect("vector file");
    body.split('\n').filter(|l| !l.trim().is_empty()).map(vector).collect()
}

fn m1_vectors() -> Vec<Vector> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(vectors_dir())
        .expect("vectors dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    assert!(!files.is_empty());
    files.iter().flat_map(|p| load(p)).collect()
}

/// The watermark before each step of `v`, as M1 threads it.
fn priors(v: &Vector) -> Vec<Option<Watermark>> {
    let mut out = Vec::with_capacity(v.requests.len());
    let mut prior = v.initial.clone();
    for r in &v.requests {
        out.push(prior.clone());
        prior = advance(&v.cfg, prior.as_ref(), r).watermark_after;
    }
    out
}

#[test]
fn advance_equals_composition_on_m1_vectors() {
    let vs = m1_vectors();
    let mut steps = 0;
    let mut kinds = std::collections::BTreeSet::new();
    for v in &vs {
        for (n, (r, p)) in v.requests.iter().zip(priors(v)).enumerate() {
            let a = advance(&v.cfg, p.as_ref(), r);
            assert_eq!(a, composed(&v.cfg, p.as_ref(), r), "vector {} step {n}", v.id);
            kinds.insert(format!("{:?}", a.outcome));
            steps += 1;
        }
    }
    assert!(steps >= 73, "{steps} steps");
    // every outcome the M1 vectors reach is compared here
    for k in ["Receipt", "Silence", "OutOfScope", "Excluded(\"depth_cap\")", "Refusal(\"unknown_op\")"] {
        assert!(kinds.contains(k), "{k} not reached: {kinds:?}");
    }
}

// ---- seeded mutations -------------------------------------------------------------------------

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const JSONISH: &[u8] = b"{}[],:\"\\ \n0123456789-.eEtrufalsn";

fn mutate(rng: &mut SplitMix, base: &[u8]) -> Vec<u8> {
    let mut b = base.to_vec();
    for _ in 0..1 + rng.below(3) {
        let byte = if rng.below(2) == 0 { rng.next() as u8 } else { JSONISH[rng.below(JSONISH.len())] };
        match rng.below(3) {
            0 if !b.is_empty() => {
                let k = rng.below(b.len());
                b[k] ^= 1 << rng.below(8);
            }
            1 => {
                let k = rng.below(b.len() + 1);
                b.insert(k, byte);
            }
            _ if !b.is_empty() => {
                let k = rng.below(b.len());
                b.remove(k);
            }
            _ => b.push(byte),
        }
    }
    b
}

#[test]
fn advance_equals_composition_on_mutations() {
    let vs = load(&vectors_dir().join("handwritten.jsonl"));
    let ps: Vec<Vec<Option<Watermark>>> = vs.iter().map(priors).collect();
    let mut rng = SplitMix(0x4d32);
    let mut receipts = 0;
    let mut refusals = 0;
    for n in 0..100_000 {
        let vi = rng.below(vs.len());
        let v = &vs[vi];
        if v.requests.is_empty() {
            continue;
        }
        let si = rng.below(v.requests.len());
        let data = mutate(&mut rng, &v.requests[si]);
        let p = ps[vi][si].as_ref();
        let a = advance(&v.cfg, p, &data);
        assert_eq!(a, composed(&v.cfg, p, &data), "mutation {n} of vector {} step {si}: {data:?}", v.id);
        match a.outcome {
            Outcome::Receipt => receipts += 1,
            Outcome::Refusal(_) => refusals += 1,
            _ => {}
        }
    }
    // the mutations reach past the parser, not only into silence
    eprintln!("mutations: {receipts} receipts, {refusals} refusals of 100000");
    assert!(receipts > 1000 && refusals > 1000, "receipts {receipts} refusals {refusals}");
}

// ---- the pieces the executable answers itself -------------------------------------------------

const KID: &str = "val1";

fn cfg() -> WitnessConfig {
    let mut seed = [0u8; 32];
    for (k, b) in seed.iter_mut().enumerate() {
        *b = k as u8;
    }
    WitnessConfig::new(PyStr::from_str("w1"), KID, seed).unwrap()
}

#[test]
fn ping_line_bytes() {
    assert_eq!(ping_line(&PyStr::from_str("w1")), b"{\"ok\": true, \"witness_id\": \"w1\", \"tls\": \"TLSv1.3\"}\n");
    let e = ping_line(&PyStr::from_str("é"));
    assert!(e.windows(6).any(|w| w == b"\\u00e9"), "{}", String::from_utf8_lossy(&e));
    assert_eq!(cfg().witness_id(), &PyStr::from_str("w1"));
}

#[test]
fn refusal_and_pin_lines() {
    assert_eq!(refusal_line("unknown_op"), b"{\"ok\": false, \"error\": \"unknown_op\"}\n");
    assert_eq!(UNAUTHORIZED_PIN_LINE, b"{\"ok\":false,\"error\":\"unauthorized_client_pin\"}\n");
}

#[test]
fn query_receipt_nothing() {
    let s = query_receipt(&cfg(), None);
    assert_eq!(s.outcome, Outcome::Receipt);
    let want = format!("{{\"d\":\"\",\"h\":0,\"k\":\"{KID}\",\"lr\":-1,\"lv\":\"Nil\",\"mr\":-1,\"seq\":0,\"v\":2,\"w\":\"w1\"}}");
    assert_eq!(String::from_utf8(s.signed_body.unwrap()).unwrap(), want);
    assert!(s.response_line.unwrap().starts_with(b"{\"ok\": true, \"v\": 2, \"witness_id\": \"w1\""));
    // nothing is stored by a QUERY
    assert_eq!(s.watermark_after, None);
}

#[test]
fn query_receipt_row() {
    let row = Watermark {
        height: 4,
        max_seq: 9,
        max_round: 2,
        lock_round: 1,
        lock_val: PyStr::from_str("v"),
        op_digest: "ab".repeat(32),
    };
    let s = query_receipt(&cfg(), Some(&row));
    let want = format!(
        "{{\"d\":\"{}\",\"h\":4,\"k\":\"{KID}\",\"lr\":1,\"lv\":\"v\",\"mr\":2,\"seq\":9,\"v\":2,\"w\":\"w1\"}}",
        "ab".repeat(32)
    );
    assert_eq!(String::from_utf8(s.signed_body.clone().unwrap()).unwrap(), want);
    let r = receipt(&cfg(), row.clone());
    assert_eq!((s.signed_body, s.signature, s.response_line), (r.signed_body, r.signature, r.response_line));
    assert_eq!(s.watermark_after, Some(row));
}

fn line(body: &str) -> Vec<u8> {
    format!("{body}\n").into_bytes()
}

#[test]
fn seed_ops_and_query_nonce() {
    let c = cfg();
    assert_eq!(classify(&c, &line(&format!("{{\"op\":\"SEED\",\"key_id\":\"{KID}\"}}"))), Request::SeedOp);
    assert_eq!(classify(&c, &line(&format!("{{\"op\":\"SEED_CHALLENGE\",\"key_id\":\"{KID}\"}}"))), Request::SeedOp);
    assert_eq!(
        classify(&c, &line("{\"op\":\"SEED\",\"key_id\":\"other\"}")),
        Request::Refusal("cross_validator_spoof_refused")
    );
    assert_eq!(classify(&c, &line(&format!("{{\"op\":\"QUERY\",\"key_id\":\"{KID}\",\"nonce\":\"zz\"}}"))), Request::Query);
    assert_eq!(classify(&c, &line(&format!("{{\"op\":\"QUERY\",\"key_id\":\"{KID}\"}}"))), Request::Query);
    assert_eq!(classify(&c, &line(&format!("{{\"op\":\"OTHER\",\"key_id\":\"{KID}\"}}"))), Request::Refusal("unknown_op"));
}

#[test]
fn classify_order() {
    let c = cfg();
    assert_eq!(classify(&c, b""), Request::Silence);
    assert_eq!(classify(&c, b"[1]\n"), Request::Silence);
    assert_eq!(classify(&c, b"\xff\n"), Request::Silence);
    // PING comes before the key check
    assert_eq!(classify(&c, &line("{\"op\":\"PING\",\"key_id\":\"other\"}")), Request::Ping);
    // D1: a non-string key id never matches
    assert_eq!(classify(&c, &line("{\"op\":\"QUERY\",\"key_id\":1}")), Request::Refusal("cross_validator_spoof_refused"));
    assert_eq!(
        classify(&c, &line(&format!("{{\"op\":\"ADVANCE\",\"key_id\":\"{KID}\",\"v\":3}}"))),
        Request::Refusal("unsupported_protocol")
    );
    assert_eq!(
        classify(&c, &line(&format!("{{\"op\":\"ADVANCE\",\"key_id\":\"{KID}\",\"v\":2}}"))),
        Request::Refusal("bad_request")
    );
    let d = "ab".repeat(32);
    let adv = format!(
        "{{\"op\":\"ADVANCE\",\"key_id\":\"{KID}\",\"v\":2,\"height\":1,\"seq\":3,\"max_round\":0,\"lock_round\":-1,\"lock_val\":\"Nil\",\"op_digest\":\"{d}\"}}"
    );
    let Request::Advance(f) = classify(&c, &line(&adv)) else { panic!("advance") };
    assert_eq!((f.h, f.seq, f.mr, f.lr, &f.lv, f.digest.as_str()), (1, 3, 0, -1, &PyStr::from_str("Nil"), d.as_str()));
    let w = fields_watermark(&f);
    assert!(matches!(store_rule(None, &f), Ok(Store::Write)));
    assert!(matches!(store_rule(Some(&w), &f), Ok(Store::Replay)));
}
