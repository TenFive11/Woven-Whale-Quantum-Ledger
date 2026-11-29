//! The unanchored reference handler (`Handler.handle`), split at its database boundary.
//!
//! `classify` is everything the reference does before `witness_store_advance`: UTF-8 decoding,
//! `json.loads`, the object check, the PING branch, the key binding (H7), `v == 2` and
//! `witness_request_storable` (H4 to H9, H17). `store_rule` is the decision the reference takes
//! inside its transaction, and `receipt` signs what was stored. The witness executable runs the
//! SQL transaction between the two; `advance()` is the same composition with the database
//! replaced by the prior watermark. Nothing here does I/O.

use super::advance::{plain, Outcome, Step, Watermark, WitnessConfig, LOCK_VAL_MAX, WITNESS_PROTOCOL};
use crate::canonical::{dumps_default, dumps_sorted_compact, Field};
use crate::crypto::sign;
use crate::pyjson::{loads, ParseError, PyInt, PyStr, Value};

/// The six storable fields of an ADVANCE, as `witness_request_storable` accepted them.
#[derive(Clone, PartialEq, Debug)]
pub struct Fields {
    pub h: i64,
    pub seq: i64,
    pub mr: i64,
    pub lr: i64,
    pub lv: PyStr,
    pub digest: String,
}

/// What the reference does with a framed request before it touches the database.
#[derive(Clone, PartialEq, Debug)]
pub enum Request {
    /// H3, H4: nothing is sent.
    Silence,
    /// H5: nesting at the M1 depth cap. Silence on the wire; outside the parity domain.
    Excluded,
    /// H7, H8, H9, H17: the refusal line for this code.
    Refusal(&'static str),
    /// H6, before the key check.
    Ping,
    /// H16, after the key check, whatever `nonce` holds.
    Query,
    /// An ADVANCE that passed H7 to H9.
    Advance(Fields),
    /// `SEED_CHALLENGE` or `SEED` after the key check. Unanchored, the caller answers `unknown_op`.
    SeedOp,
}

/// `witness_store_advance`'s decision on a storable request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Store {
    /// No row, or (h, seq) above it: write the request's fields.
    Write,
    /// Equal (h, seq) and the same tuple: nothing is written; the receipt repeats the row.
    Replay,
}

/// H2, compact, sent before any read.
pub const UNAUTHORIZED_PIN_LINE: &[u8] = b"{\"ok\":false,\"error\":\"unauthorized_client_pin\"}\n";

/// A Python int (not a bool) that fits `i64`; a bigger int is not storable anyway.
fn as_int(v: Option<&Value>) -> Option<i64> {
    let v = match v { Some(Value::Bool(_)) => return None, other => other }; // guard:bool_not_int
    match v {
        Some(Value::Int(PyInt::Small(n))) => Some(*n),
        _ => None,
    }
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

/// Python `req.get("v") != 2` is false: an int 2 or a float 2.0, never a bool.
fn protocol_is_2(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Int(PyInt::Small(n))) => *n == WITNESS_PROTOCOL,
        Some(Value::Float(x)) => *x == WITNESS_PROTOCOL as f64,
        _ => false,
    }
}

/// The reference's branches up to `witness_store_advance`, in its order. `framed` is what the
/// read loop returned (`read_request`).
pub fn classify(cfg: &WitnessConfig, framed: &[u8]) -> Request {
    if framed.is_empty() {
        return Request::Silence;
    }
    let Ok(text) = std::str::from_utf8(framed) else { return Request::Silence };
    let req = match loads(text) {
        Ok(v) => v,
        Err(ParseError::DepthCap) => return Request::Excluded,
        Err(_) => return Request::Silence,
    };
    if !matches!(req, Value::Object(_)) {
        return Request::Silence;
    }
    let op = req.get("op");
    let is_op = |name: &str| matches!(op, Some(Value::Str(s)) if s.eq_str(name));
    if is_op("PING") {
        return Request::Ping;
    }
    // D1: the bound key conforms, so `str(key_id) == bound` only for a string key_id equal to it.
    if !matches!(req.get("key_id"), Some(Value::Str(k)) if k.eq_str(&cfg.bound_key_id)) { return Request::Refusal("cross_validator_spoof_refused"); } // guard:key_binding
    if is_op("ADVANCE") {
        if !protocol_is_2(req.get("v")) {
            return Request::Refusal("unsupported_protocol");
        }
        return match storable(&req) {
            Some(f) => Request::Advance(f),
            None => Request::Refusal("bad_request"),
        };
    }
    if is_op("QUERY") {
        return Request::Query;
    }
    if is_op("SEED_CHALLENGE") || is_op("SEED") {
        return Request::SeedOp;
    }
    Request::Refusal("unknown_op")
}

/// `witness_store_advance`, without the database.
pub fn store_rule(prior: Option<&Watermark>, f: &Fields) -> Result<Store, &'static str> {
    let Some(p) = prior else { return Ok(Store::Write) };
    let (h, seq) = (f.h, f.seq);
    if h < p.height || seq < p.max_seq { return Err("monotonic_regression"); } // guard:monotonic
    if (h, seq) == (p.height, p.max_seq) { return if (f.mr, f.lr, &f.lv, &f.digest) == (p.max_round, p.lock_round, &p.lock_val, &p.op_digest) { Ok(Store::Replay) } else { Err("conflicting_equal_sequence_advance") }; } // guard:equal_seq
    Ok(Store::Write)
}

/// The watermark an accepted ADVANCE writes.
pub fn fields_watermark(f: &Fields) -> Watermark {
    Watermark {
        height: f.h,
        max_seq: f.seq,
        max_round: f.mr,
        lock_round: f.lr,
        lock_val: f.lv.clone(),
        op_digest: f.digest.clone(),
    }
}

/// `sign_receipt`: the signed body and the response line for `w`, which becomes the stored state.
pub fn receipt(cfg: &WitnessConfig, w: Watermark) -> Step {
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

/// What the unanchored reference signs for a QUERY with no row for the key.
fn nothing_recorded() -> Watermark {
    Watermark { height: 0, max_seq: 0, max_round: -1, lock_round: -1, lock_val: PyStr::from_str("Nil"), op_digest: String::new() }
}

/// H16: the receipt of the key's row, or of `(0, 0, -1, -1, "Nil", "")` when there is none. A
/// QUERY stores nothing, so `watermark_after` is the row itself.
pub fn query_receipt(cfg: &WitnessConfig, row: Option<&Watermark>) -> Step {
    let w = row.cloned().unwrap_or_else(nothing_recorded); // guard:query_row
    Step { watermark_after: row.cloned(), ..receipt(cfg, w) }
}

/// `json.dumps({"ok": False, "error": code}) + "\n"`.
pub fn refusal_line(code: &str) -> Vec<u8> {
    let code = PyStr::from_str(code);
    let mut line = dumps_default(&[("ok", Field::Bool(false)), ("error", Field::Str(&code))]);
    line.push(b'\n');
    line
}

/// H6: `json.dumps({"ok": True, "witness_id": witness_id, "tls": "TLSv1.3"}) + "\n"`. The witness
/// accepts TLS 1.3 only, so `ssock.version()` is always `"TLSv1.3"`.
pub fn ping_line(witness_id: &PyStr) -> Vec<u8> {
    let tls = PyStr::from_str("TLSv1.3");
    let mut line = dumps_default(&[
        ("ok", Field::Bool(true)),
        ("witness_id", Field::Str(witness_id)),
        ("tls", Field::Str(&tls)),
    ]);
    line.push(b'\n');
    line
}

/// The M1 refusal step: nothing is stored.
pub(crate) fn refuse(error: &'static str, prior: Option<&Watermark>) -> Step {
    Step { response_line: Some(refusal_line(error)), ..plain(Outcome::Refusal(error), prior) }
}
