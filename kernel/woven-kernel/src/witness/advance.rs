//! The unanchored ADVANCE transition, a step-for-step port of the pinned witness handler.

use crate::canonical::{dumps_default, dumps_sorted_compact, Field};
use crate::crypto::sign;
use crate::keyid::key_id_conforms;
use crate::pyjson::{loads, ParseError, PyInt, PyStr, Value};

pub const WITNESS_PROTOCOL: i64 = 2;
pub const READ_CHUNK: usize = 4096;
pub const READ_CAP: usize = 65536;
pub const LOCK_VAL_MAX: usize = 4096;

#[derive(Clone, PartialEq, Debug)]
pub struct Watermark {
    pub height: i64,
    pub max_seq: i64,
    pub max_round: i64,
    pub lock_round: i64,
    pub lock_val: PyStr,
    pub op_digest: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Receipt,
    Refusal(&'static str),
    Silence,
    OutOfScope,
    Excluded(&'static str),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Step {
    pub outcome: Outcome,
    /// The stored watermark after the step: the prior one when nothing is stored.
    pub watermark_after: Option<Watermark>,
    pub signed_body: Option<Vec<u8>>,
    pub signature: Option<[u8; 64]>,
    pub response_line: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfigError {
    KeyId,
}

pub struct WitnessConfig {
    witness_id: PyStr,
    bound_key_id: String,
    seed: [u8; 32],
}

impl WitnessConfig {
    pub fn new(witness_id: PyStr, bound_key_id: &str, seed: [u8; 32]) -> Result<WitnessConfig, ConfigError> {
        if !key_id_conforms(bound_key_id) {
            return Err(ConfigError::KeyId);
        }
        Ok(WitnessConfig { witness_id, bound_key_id: bound_key_id.to_string(), seed })
    }
}

/// What the reference reads: 4096-byte chunks until the buffer ends with a newline or holds
/// at least 65536 bytes, or the data runs out.
pub fn read_request(data: &[u8]) -> &[u8] {
    let mut end = 0;
    while end < data.len() && !data[..end].ends_with(b"\n") && end < READ_CAP {
        end = (end + READ_CHUNK).min(data.len());
    }
    &data[..end]
}

fn plain(outcome: Outcome, prior: Option<&Watermark>) -> Step {
    Step { outcome, watermark_after: prior.cloned(), signed_body: None, signature: None, response_line: None }
}

fn silent(prior: Option<&Watermark>) -> Step { plain(Outcome::Silence, prior) } // guard:silence

fn refuse(error: &'static str, prior: Option<&Watermark>) -> Step {
    let mut line = format!("{{\"ok\": false, \"error\": \"{error}\"}}").into_bytes();
    line.push(b'\n');
    Step { response_line: Some(line), ..plain(Outcome::Refusal(error), prior) }
}

/// A Python int (not a bool) that fits `i64`; a bigger int is not storable anyway.
fn as_int(v: Option<&Value>) -> Option<i64> {
    let v = match v { Some(Value::Bool(_)) => return None, other => other }; // guard:bool_not_int
    match v {
        Some(Value::Int(PyInt::Small(n))) => Some(*n),
        _ => None,
    }
}

struct Fields {
    h: i64,
    seq: i64,
    mr: i64,
    lr: i64,
    lv: PyStr,
    digest: String,
}

/// `witness_request_storable`.
fn storable(req: &Value) -> Option<Fields> {
    let h = as_int(req.get("height"))?;
    let seq = as_int(req.get("seq"))?;
    let mr = as_int(req.get("max_round"))?;
    let lr = as_int(req.get("lock_round"))?;
    let lv = match req.get("lock_val") {
        Some(Value::Str(s)) => s.clone(),
        _ => return None,
    };
    let digest = match req.get("op_digest") {
        Some(Value::Str(s)) => s,
        _ => return None,
    };
    if digest.0.len() != 64 || !digest.0.iter().all(|&c| matches!(c, 0x30..=0x39 | 0x61..=0x66)) {
        return None;
    }
    if !(h >= 0 && seq >= 0 && mr >= -1 && lr >= -1) {
        return None;
    }
    let n = lv.utf8_len()?;
    if n == 0 || n > LOCK_VAL_MAX {
        return None;
    }
    let digest = digest.0.iter().map(|&c| char::from(c as u8)).collect();
    Some(Fields { h, seq, mr, lr, lv, digest })
}

enum Store {
    Write,
    Replay,
}

/// `witness_store_advance`, without the database.
fn store_rule(prior: Option<&Watermark>, f: &Fields) -> Result<Store, &'static str> {
    let Some(p) = prior else { return Ok(Store::Write) };
    let (h, seq) = (f.h, f.seq);
    if h < p.height || seq < p.max_seq { return Err("monotonic_regression"); } // guard:monotonic
    if (h, seq) == (p.height, p.max_seq) { return if (f.mr, f.lr, &f.lv, &f.digest) == (p.max_round, p.lock_round, &p.lock_val, &p.op_digest) { Ok(Store::Replay) } else { Err("conflicting_equal_sequence_advance") }; } // guard:equal_seq
    Ok(Store::Write)
}

/// Python `req.get("v") != 2` is false: an int 2 or a float 2.0, never a bool.
fn protocol_is_2(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Int(PyInt::Small(n))) => *n == WITNESS_PROTOCOL,
        Some(Value::Float(x)) => *x == WITNESS_PROTOCOL as f64,
        _ => false,
    }
}

fn receipt(cfg: &WitnessConfig, w: Watermark) -> Step {
    let kid = PyStr::from_str(&cfg.bound_key_id);
    let digest = PyStr::from_str(&w.op_digest);
    let body = dumps_sorted_compact(&[
        ("v", Field::Int(WITNESS_PROTOCOL)),
        ("w", Field::Str(&cfg.witness_id)),
        ("k", Field::Str(&kid)),
        ("h", Field::Int(w.height)),
        ("seq", Field::Int(w.max_seq)),
        ("mr", Field::Int(w.max_round)),
        ("lr", Field::Int(w.lock_round)),
        ("lv", Field::Str(&w.lock_val)),
        ("d", Field::Str(&digest)),
    ]);
    let sig = sign(&cfg.seed, &body);
    let sig_hex = PyStr::from_str(&sig.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let mut line = dumps_default(&[
        ("ok", Field::Bool(true)),
        ("v", Field::Int(WITNESS_PROTOCOL)),
        ("witness_id", Field::Str(&cfg.witness_id)),
        ("key_id", Field::Str(&kid)),
        ("height", Field::Int(w.height)),
        ("max_seq", Field::Int(w.max_seq)),
        ("max_round", Field::Int(w.max_round)),
        ("lock_round", Field::Int(w.lock_round)),
        ("lock_val", Field::Str(&w.lock_val)),
        ("op_digest", Field::Str(&digest)),
        ("sig_hex", Field::Str(&sig_hex)),
    ]);
    line.push(b'\n');
    Step {
        outcome: Outcome::Receipt,
        watermark_after: Some(w),
        signed_body: Some(body),
        signature: Some(sig),
        response_line: Some(line),
    }
}

pub fn advance(cfg: &WitnessConfig, prior: Option<&Watermark>, data: &[u8]) -> Step {
    let buf = read_request(data);
    if buf.is_empty() {
        return silent(prior);
    }
    let Ok(text) = std::str::from_utf8(buf) else { return silent(prior) };
    let req = match loads(text) {
        Ok(v) => v,
        Err(ParseError::DepthCap) => return plain(Outcome::Excluded("depth_cap"), prior),
        Err(_) => return silent(prior),
    };
    if !matches!(req, Value::Object(_)) {
        return silent(prior);
    }
    let op = req.get("op");
    let is_op = |name: &str| matches!(op, Some(Value::Str(s)) if s.eq_str(name));
    if is_op("PING") {
        return plain(Outcome::OutOfScope, prior);
    }
    match req.get("key_id") {
        Some(Value::Str(k)) if k.eq_str(&cfg.bound_key_id) => {}
        _ => return refuse("cross_validator_spoof_refused", prior),
    }
    if is_op("ADVANCE") {
        if !protocol_is_2(req.get("v")) {
            return refuse("unsupported_protocol", prior);
        }
        let Some(f) = storable(&req) else { return refuse("bad_request", prior) };
        return match store_rule(prior, &f) {
            Err(e) => refuse(e, prior),
            Ok(Store::Replay) => receipt(cfg, prior.cloned().unwrap_or_else(|| unreachable!())),
            Ok(Store::Write) => receipt(
                cfg,
                Watermark { height: f.h, max_seq: f.seq, max_round: f.mr, lock_round: f.lr, lock_val: f.lv, op_digest: f.digest },
            ),
        };
    }
    if is_op("QUERY") {
        return plain(Outcome::OutOfScope, prior);
    }
    refuse("unknown_op", prior)
}
