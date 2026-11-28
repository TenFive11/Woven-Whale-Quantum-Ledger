//! Vector parsing and validation (spec §5.5).

use crate::b64;
use woven_kernel::pyjson::{loads, PyInt, PyStr, Value};
use woven_kernel::witness::advance::{Watermark, WitnessConfig};

pub struct Vector {
    pub id: PyStr,
    pub cfg: WitnessConfig,
    pub initial: Option<Watermark>,
    pub requests: Vec<Vec<u8>>,
}

/// An error carries the vector id (or `<unknown>`) and the reason.
pub struct VectorError {
    pub id: String,
    pub reason: String,
}

fn display_id(id: &PyStr) -> String {
    id.0.iter().map(|&c| char::from_u32(c).unwrap_or('\u{fffd}')).collect()
}

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a PyStr, String> {
    match v.get(key) {
        Some(Value::Str(s)) => Ok(s),
        Some(_) => Err(format!("{key} is not a string")),
        None => Err(format!("{key} is missing")),
    }
}

fn to_string(s: &PyStr, what: &str) -> Result<String, String> {
    s.0.iter()
        .map(|&c| char::from_u32(c))
        .collect::<Option<String>>()
        .ok_or_else(|| format!("{what} holds a surrogate"))
}

fn int(v: &Value, key: &str) -> Result<i64, String> {
    match v.get(key) {
        Some(Value::Int(PyInt::Small(n))) => Ok(*n),
        Some(Value::Int(PyInt::Big)) => Err(format!("initial.{key} is out of range")),
        Some(_) => Err(format!("initial.{key} is not an integer")),
        None => Err(format!("initial.{key} is missing")),
    }
}

fn hex_seed(s: &str) -> Result<[u8; 32], String> {
    let b = s.as_bytes();
    if b.len() != 64 || !b.iter().all(u8::is_ascii_hexdigit) {
        return Err("seed_hex is not 64 hex digits".into());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "seed_hex is not hex".to_string())?;
    }
    Ok(out)
}

fn initial(v: &Value) -> Result<Option<Watermark>, String> {
    match v.get("initial") {
        None => Err("initial is missing".into()),
        Some(Value::Null) => Ok(None),
        Some(o @ Value::Object(_)) => {
            let digest = match o.get("op_digest") {
                Some(Value::Str(s)) => to_string(s, "initial.op_digest")?,
                Some(_) => return Err("initial.op_digest is not a string".into()),
                None => return Err("initial.op_digest is missing".into()),
            };
            let lock_val = match o.get("lock_val") {
                Some(Value::Str(s)) => s.clone(),
                Some(_) => return Err("initial.lock_val is not a string".into()),
                None => return Err("initial.lock_val is missing".into()),
            };
            Ok(Some(Watermark {
                height: int(o, "height")?,
                max_seq: int(o, "max_seq")?,
                max_round: int(o, "max_round")?,
                lock_round: int(o, "lock_round")?,
                lock_val,
                op_digest: digest,
            }))
        }
        Some(_) => Err("initial is neither null nor an object".into()),
    }
}

fn build(v: &Value, id: &PyStr) -> Result<Vector, String> {
    let _ = string(v, "source")?;
    match v.get("provenance") {
        Some(Value::Object(_)) => {}
        Some(_) => return Err("provenance is not an object".into()),
        None => return Err("provenance is missing".into()),
    }
    let witness_id = string(v, "witness_id")?.clone();
    let bound = to_string(string(v, "bound_key_id")?, "bound_key_id")?;
    let seed = hex_seed(&to_string(string(v, "seed_hex")?, "seed_hex")?)?;
    let cfg = WitnessConfig::new(witness_id, &bound, seed)
        .map_err(|_| "bound_key_id does not conform".to_string())?;
    let initial = initial(v)?;
    let steps = match v.get("steps") {
        Some(Value::Array(a)) => a,
        Some(_) => return Err("steps is not an array".into()),
        None => return Err("steps is missing".into()),
    };
    let mut requests = Vec::with_capacity(steps.len());
    for (i, s) in steps.iter().enumerate() {
        let b = match s.get("request_b64") {
            Some(Value::Str(b)) => to_string(b, "request_b64").map_err(|e| format!("step {i}: {e}"))?,
            _ => return Err(format!("step {i}: request_b64 is missing or not a string")),
        };
        requests.push(b64::decode(&b).map_err(|e| format!("step {i}: {e}"))?);
    }
    Ok(Vector { id: id.clone(), cfg, initial, requests })
}

pub fn parse_line(line: &str) -> Result<Vector, VectorError> {
    let unknown = |reason: String| VectorError { id: "<unknown>".into(), reason };
    let v = loads(line).map_err(|e| unknown(format!("not valid JSON ({e:?})")))?;
    let id = match v.get("id") {
        Some(Value::Str(s)) => s,
        Some(_) => return Err(unknown("id is not a string".into())),
        None => return Err(unknown("id is missing".into())),
    };
    build(&v, id).map_err(|reason| VectorError { id: display_id(id), reason })
}
