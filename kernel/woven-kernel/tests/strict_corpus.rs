//! M3-10 inside `cargo test`: the strict boundary on every vector of the WOVEN-ED25519-STRICT-1
//! corpus (`verification/ed25519_strict/corpus.json`, verdicts and reasons from the specification
//! model `spec.py`, never from a backend).
//!
//! - The conformance path (every clause in the model's order) gives the model's verdict and reason.
//! - The production path (`admit_public_key`, then the signature clauses of `verify`) gives the
//!   model's verdict; its reason is one of the clauses the vector fails (`violations`), because
//!   admission runs the A clauses first.
//!
//! `WOVEN_STRICT_CORPUS` names the corpus (the planted-fault runner sets it for its kernel copies);
//! otherwise it is found relative to this crate in the repository. A missing corpus fails.
//! Disagreements are printed as `VIOLATION:corpus:<expected reason>` lines.

use std::collections::BTreeMap;
use std::path::PathBuf;

use woven_kernel::pyjson::{self, Value};
use woven_kernel::strict::{self, Reason, conformance};

fn corpus_path() -> PathBuf {
    match std::env::var_os("WOVEN_STRICT_CORPUS") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../verification/ed25519_strict/corpus.json"),
    }
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::Str(s)) => s
            .0
            .iter()
            .map(|&cp| char::from_u32(cp).expect("corpus strings hold no lone surrogate"))
            .collect(),
        other => panic!("field {key}: {other:?}"),
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn code(r: Result<(), Reason>) -> (bool, &'static str) {
    match r {
        Ok(()) => (true, strict::OK_CODE),
        Err(r) => (false, r.code()),
    }
}

struct Vector {
    id: String,
    family: String,
    text_layer: bool,
    key: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    accept: bool,
    reason: String,
    violations: Vec<String>,
}

fn load() -> Vec<Vector> {
    let path = corpus_path();
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let doc = pyjson::loads(&raw).expect("corpus.json parses");
    assert_eq!(text(&doc, "policy"), strict::POLICY_ID);
    let Some(Value::Array(vectors)) = doc.get("vectors") else { panic!("no vectors") };
    vectors
        .iter()
        .map(|v| {
            let text_layer = text(v, "layer") == "text";
            let (key, sig) = if text_layer {
                (text(v, "key_text").into_bytes(), text(v, "sig_text").into_bytes())
            } else {
                (unhex(&text(v, "key_hex")), unhex(&text(v, "sig_hex")))
            };
            let expect = v.get("expect").expect("expect");
            let Some(Value::Bool(accept)) = expect.get("accept") else { panic!("expect.accept") };
            let Some(Value::Array(viol)) = v.get("violations") else { panic!("violations") };
            Vector {
                id: text(v, "id"),
                family: text(v, "family"),
                text_layer,
                key,
                msg: unhex(&text(v, "msg_hex")),
                sig,
                accept: *accept,
                reason: text(expect, "reason"),
                violations: viol
                    .iter()
                    .map(|x| match x {
                        Value::Str(s) => s.0.iter().map(|&c| char::from_u32(c).unwrap()).collect(),
                        other => panic!("violation {other:?}"),
                    })
                    .collect(),
            }
        })
        .collect()
}

/// The production path: text layer, admission, then `verify`'s signature clauses.
fn production(v: &Vector) -> Result<(), Reason> {
    let (key, sig) = if v.text_layer {
        let key = std::str::from_utf8(&v.key).map_err(|_| Reason::HexKeyMalformed).and_then(strict::parse_key_hex)?;
        let sig = std::str::from_utf8(&v.sig).map_err(|_| Reason::HexSigMalformed).and_then(strict::parse_signature_hex)?;
        (key, sig)
    } else {
        (v.key.clone(), v.sig.clone())
    };
    let admitted = strict::admit_public_key(&key)?;
    conformance::verify_admitted_bytes(&admitted, &v.msg, &sig)
}

#[test]
fn every_corpus_vector_matches_the_model() {
    let vectors = load();
    assert_eq!(vectors.len(), 3028);
    let mut bad: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut accepted = 0;
    for v in &vectors {
        let got = if v.text_layer {
            conformance::evaluate_text(&v.key, &v.msg, &v.sig)
        } else {
            conformance::evaluate_bytes(&v.key, &v.msg, &v.sig)
        };
        let (acc, reason) = code(got);
        accepted += usize::from(acc);
        if (acc, reason) != (v.accept, v.reason.as_str()) {
            bad.entry(v.reason.clone()).or_default().push(format!("{} ({}): got {acc} {reason}", v.id, v.family));
        }
    }
    for (want, ids) in &bad {
        println!("VIOLATION:corpus:{want} {} vectors, first: {}", ids.len(), ids[0]);
    }
    assert!(bad.is_empty(), "conformance path disagrees with the model on {} reasons", bad.len());
    assert_eq!(accepted, vectors.iter().filter(|v| v.accept).count());
}

#[test]
fn production_path_has_the_models_verdict() {
    let vectors = load();
    let mut bad = Vec::new();
    for v in &vectors {
        let (acc, reason) = code(production(v));
        let reason_ok = if v.accept {
            reason == strict::OK_CODE
        } else {
            reason == v.reason || v.violations.iter().any(|x| x == reason)
        };
        if acc != v.accept || !reason_ok {
            bad.push(format!("{} ({}): want {} {}, got {acc} {reason}", v.id, v.family, v.accept, v.reason));
        }
    }
    for b in bad.iter().take(20) {
        println!("VIOLATION:corpus:production {b}");
    }
    assert!(bad.is_empty(), "production path disagrees with the model on {} vectors", bad.len());
}
