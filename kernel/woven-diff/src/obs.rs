//! One observation line per step.

use crate::b64;
use woven_kernel::canonical::{dumps_sorted_compact, write_str, Field};
use woven_kernel::pyjson::PyStr;
use woven_kernel::witness::advance::{Outcome, Step, Watermark};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn opt(v: &Option<PyStr>) -> Field<'_> {
    v.as_ref().map_or(Field::Null, Field::Str)
}

fn watermark_json(w: &Watermark) -> Vec<u8> {
    let digest = PyStr::from_str(&w.op_digest);
    let mut lock_val = Vec::new();
    write_str(&mut lock_val, &w.lock_val);
    dumps_sorted_compact(&[
        ("height", Field::Int(w.height)),
        ("max_seq", Field::Int(w.max_seq)),
        ("max_round", Field::Int(w.max_round)),
        ("lock_round", Field::Int(w.lock_round)),
        ("lock_val", Field::Raw(&lock_val)),
        ("op_digest", Field::Str(&digest)),
    ])
}

pub fn observation(id: &PyStr, step: usize, s: &Step) -> Vec<u8> {
    let (outcome, error) = match s.outcome {
        Outcome::Receipt => ("receipt", None),
        Outcome::Refusal(e) => ("refusal", Some(e)),
        Outcome::Silence => ("silence", None),
        Outcome::OutOfScope => ("out_of_scope", None),
        Outcome::Excluded(_) => ("excluded", Some("depth_cap")),
    };
    let outcome = PyStr::from_str(outcome);
    let error = error.map(PyStr::from_str);
    let imp = PyStr::from_str("rust");
    let wm = s.watermark_after.as_ref().map(watermark_json);
    let body = s.signed_body.as_deref().map(|b| PyStr::from_str(&b64::encode(b)));
    let sig = s.signature.as_ref().map(|b| PyStr::from_str(&hex(b)));
    let resp = s.response_line.as_deref().map(|b| PyStr::from_str(&b64::encode(b)));
    dumps_sorted_compact(&[
        ("id", Field::Str(id)),
        ("step", Field::Int(step as i64)),
        ("impl", Field::Str(&imp)),
        ("outcome", Field::Str(&outcome)),
        ("error", opt(&error)),
        ("watermark_after", wm.as_deref().map_or(Field::Null, Field::Raw)),
        ("signed_body_b64", opt(&body)),
        ("sig_hex", opt(&sig)),
        ("response_line_b64", opt(&resp)),
    ])
}
