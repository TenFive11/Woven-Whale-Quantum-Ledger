//! The witness config loader. It reads the runner's `_write_witness_cfg` JSON with the
//! reference's coercions (`int(x)`, `bytes.fromhex`) and fails closed on anything else.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use woven_kernel::keyid::key_id_conforms;
use woven_kernel::pyjson::{self, PyInt, PyStr, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub witness_id: PyStr,
    pub port: u16,
    pub db_path: PathBuf,
    pub seed: [u8; 32],
    pub pin_to_key: BTreeMap<String, String>,
    pub srv_crt: PathBuf,
    pub srv_key: PathBuf,
    pub ca_crt: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    Read,
    Json,
    Missing(&'static str),
    Invalid(&'static str),
    Anchored,
}

/// Python `int(v)` on a JSON value, as far as a port needs it. `None` is a Python exception or
/// a value outside `i64`. Differences from Python, both fail-closed: only ASCII whitespace is
/// stripped from strings (Python strips all Unicode whitespace), and non-ASCII digits are
/// refused (Python accepts them).
pub fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(PyInt::Small(n)) => Some(*n),
        Value::Int(PyInt::Big) => None,
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Float(f) => {
            if !f.is_finite() {
                return None;
            }
            let t = f.trunc();
            if (-(2f64.powi(63))..2f64.powi(63)).contains(&t) {
                Some(t as i64)
            } else {
                None
            }
        }
        Value::Str(s) => {
            let text: String =
                s.0.iter()
                    .map(|&c| char::from_u32(c))
                    .collect::<Option<_>>()?;
            parse_int_str(&text)
        }
        _ => None,
    }
}

fn is_py_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

fn parse_int_str(text: &str) -> Option<i64> {
    let t = text.trim_matches(is_py_ws);
    let (neg, digits) = match t.as_bytes().first()? {
        b'+' => (false, &t[1..]),
        b'-' => (true, &t[1..]),
        _ => (false, t),
    };
    let b = digits.as_bytes();
    if b.is_empty() || !b[0].is_ascii_digit() || !b[b.len() - 1].is_ascii_digit() {
        return None;
    }
    let mut acc: i128 = 0;
    let mut prev_us = false;
    for &c in b {
        if c == b'_' {
            if prev_us {
                return None;
            }
            prev_us = true;
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        prev_us = false;
        acc = acc.checked_mul(10)?.checked_add(i128::from(c - b'0'))?;
        if acc > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let n = if neg { -acc } else { acc };
    i64::try_from(n).ok()
}

/// Python `bytes.fromhex(s)`: ASCII whitespace is skipped before a pair, never inside one.
pub fn py_fromhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if is_py_ws(b[i] as char) {
            i += 1;
            continue;
        }
        let hi = hex_val(b[i])?;
        let lo = hex_val(*b.get(i + 1)?)?;
        out.push(hi << 4 | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn pystr_to_string(s: &PyStr) -> Option<String> {
    s.0.iter().map(|&c| char::from_u32(c)).collect()
}

fn required<'a>(root: &'a Value, key: &'static str) -> Result<&'a Value, ConfigError> {
    root.get(key).ok_or(ConfigError::Missing(key))
}

fn path_field(root: &Value, key: &'static str) -> Result<PathBuf, ConfigError> {
    match required(root, key)? {
        Value::Str(s) => pystr_to_string(s)
            .map(PathBuf::from)
            .ok_or(ConfigError::Invalid(key)),
        _ => Err(ConfigError::Invalid(key)),
    }
}

pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let bytes = std::fs::read(path).map_err(|_| ConfigError::Read)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ConfigError::Json)?;
    let root = pyjson::loads(text).map_err(|_| ConfigError::Json)?;
    if !matches!(root, Value::Object(_)) {
        return Err(ConfigError::Json);
    }
    if !matches!(root.get("anchor_path"), None | Some(Value::Null)) {
        return Err(ConfigError::Anchored);
    }
    let witness_id = match required(&root, "witness_id")? {
        Value::Str(s) => s.clone(),
        _ => return Err(ConfigError::Invalid("witness_id")),
    };
    let port = py_int(required(&root, "port")?)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(ConfigError::Invalid("port"))?;
    let db_path = path_field(&root, "db_path")?;
    let seed = match required(&root, "seed_hex")? {
        Value::Str(s) => pystr_to_string(s)
            .and_then(|t| py_fromhex(&t))
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or(ConfigError::Invalid("seed_hex"))?,
        _ => return Err(ConfigError::Invalid("seed_hex")),
    };
    let mut pin_to_key = BTreeMap::new();
    match required(&root, "pin_to_key")? {
        Value::Object(items) => {
            for (k, v) in items {
                let (Value::Str(v), Some(k)) = (v, pystr_to_string(k)) else {
                    return Err(ConfigError::Invalid("pin_to_key"));
                };
                let v = pystr_to_string(v).ok_or(ConfigError::Invalid("pin_to_key"))?;
                if !key_id_conforms(&v) {
                    return Err(ConfigError::Invalid("pin_to_key"));
                }
                pin_to_key.insert(k, v);
            }
        }
        _ => return Err(ConfigError::Invalid("pin_to_key")),
    }
    Ok(Config {
        witness_id,
        port,
        db_path,
        seed,
        pin_to_key,
        srv_crt: path_field(&root, "srv_crt")?,
        srv_key: path_field(&root, "srv_key")?,
        ca_crt: path_field(&root, "ca_crt")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn val(json: &str) -> Value {
        pyjson::loads(json).expect("test json")
    }

    #[test]
    fn py_int_accepts_python_forms() {
        assert_eq!(py_int(&val("5000")), Some(5000));
        assert_eq!(py_int(&val("\"5000\"")), Some(5000));
        assert_eq!(py_int(&val("\" 5_000 \"")), Some(5000));
        assert_eq!(py_int(&val("\"+7\"")), Some(7));
        assert_eq!(py_int(&val("\"-7\"")), Some(-7));
        assert_eq!(py_int(&val("5000.9")), Some(5000));
        assert_eq!(py_int(&val("-5000.9")), Some(-5000));
        assert_eq!(py_int(&val("true")), Some(1));
        assert_eq!(py_int(&val("false")), Some(0));
    }

    #[test]
    fn py_int_refuses_the_rest() {
        for bad in [
            "\"5__0\"",
            "\"_50\"",
            "\"50_\"",
            "\"0x10\"",
            "\"1e3\"",
            "\"\"",
            "\"+\"",
            "\"1 2\"",
            "\"\u{0663}\"",
            "NaN",
            "Infinity",
            "-Infinity",
            "[]",
            "{}",
            "null",
            "1e30",
            "99999999999999999999999",
            "\"99999999999999999999999\"",
            "\"+-1\"",
        ] {
            assert_eq!(py_int(&val(bad)), None, "{bad}");
        }
    }

    #[test]
    fn py_fromhex_matches_python() {
        assert_eq!(py_fromhex("0A ff"), Some(vec![10, 255]));
        assert_eq!(py_fromhex("0 A"), None);
        assert_eq!(py_fromhex(" 0a"), Some(vec![10]));
        assert_eq!(py_fromhex(""), Some(vec![]));
        assert_eq!(py_fromhex("abc"), None);
        assert_eq!(py_fromhex("zz"), None);
        assert_eq!(py_fromhex("0a\n0B"), Some(vec![10, 11]));
    }

    static N: AtomicU32 = AtomicU32::new(0);

    fn write_cfg(body: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "woven-witness-cfg-{}-{}.json",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&p, body).unwrap();
        p
    }

    const SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn cfg_with(overrides: &[(&str, &str)], extra: &str) -> Result<Config, ConfigError> {
        let mut fields: Vec<(&str, String)> = vec![
            ("witness_id", "\"w1\"".into()),
            ("port", "5000".into()),
            ("db_path", "\"/tmp/w.db\"".into()),
            ("seed_hex", format!("\"{SEED}\"")),
            ("pin_to_key", "{\"A\": \"k1\"}".into()),
            ("srv_crt", "\"/tmp/s.crt\"".into()),
            ("srv_key", "\"/tmp/s.key\"".into()),
            ("ca_crt", "\"/tmp/ca.crt\"".into()),
        ];
        for (k, v) in overrides {
            fields.retain(|(name, _)| name != k);
            if *v != "<absent>" {
                fields.push((k, (*v).to_string()));
            }
        }
        let mut body: Vec<String> = fields
            .iter()
            .map(|(k, v)| format!("\"{k}\": {v}"))
            .collect();
        if !extra.is_empty() {
            body.push(extra.to_string());
        }
        let p = write_cfg(&format!("{{{}}}", body.join(", ")));
        let r = load(&p);
        let _ = std::fs::remove_file(&p);
        r
    }

    #[test]
    fn loads_a_good_config_and_ignores_unknown_keys() {
        let c = cfg_with(&[], "\"extra\": [1, 2]").unwrap();
        assert!(c.witness_id.eq_str("w1"));
        assert_eq!(c.port, 5000);
        assert_eq!(c.db_path, PathBuf::from("/tmp/w.db"));
        assert_eq!(c.seed[31], 0x1f);
        assert_eq!(c.pin_to_key.get("A").map(String::as_str), Some("k1"));
        assert_eq!(c.ca_crt, PathBuf::from("/tmp/ca.crt"));
    }

    #[test]
    fn coerces_port_like_python() {
        assert_eq!(cfg_with(&[("port", "\"6001\"")], "").unwrap().port, 6001);
        assert_eq!(cfg_with(&[("port", "6001.7")], "").unwrap().port, 6001);
    }

    #[test]
    fn anchor_path_must_be_null_or_absent() {
        assert_eq!(
            cfg_with(&[], "\"anchor_path\": \"/x\""),
            Err(ConfigError::Anchored)
        );
        assert_eq!(
            cfg_with(&[], "\"anchor_path\": \"\""),
            Err(ConfigError::Anchored)
        );
        assert!(cfg_with(&[], "\"anchor_path\": null").is_ok());
    }

    #[test]
    fn refuses_bad_seed() {
        for bad in [
            "\"00\"",
            "\"zz\"",
            "5",
            &format!("\"{SEED}00\""),
            &format!("\"{}\"", &SEED[..62]),
        ] {
            assert_eq!(
                cfg_with(&[("seed_hex", bad)], ""),
                Err(ConfigError::Invalid("seed_hex")),
                "{bad}"
            );
        }
    }

    #[test]
    fn refuses_non_string_witness_id() {
        for bad in ["5", "null", "[]"] {
            assert_eq!(
                cfg_with(&[("witness_id", bad)], ""),
                Err(ConfigError::Invalid("witness_id"))
            );
        }
    }

    #[test]
    fn refuses_bad_pin_values() {
        for bad in [
            "{\"A\": 1}",
            "{\"A\": \"None\"}",
            "{\"A\": \"1abc\"}",
            "[]",
            "{\"A\": null}",
        ] {
            assert_eq!(
                cfg_with(&[("pin_to_key", bad)], ""),
                Err(ConfigError::Invalid("pin_to_key")),
                "{bad}"
            );
        }
    }

    #[test]
    fn refuses_port_out_of_range() {
        for bad in [
            "-1",
            "65536",
            "\"70000\"",
            "\"x\"",
            "null",
            "99999999999999999999",
        ] {
            assert_eq!(
                cfg_with(&[("port", bad)], ""),
                Err(ConfigError::Invalid("port")),
                "{bad}"
            );
        }
        assert_eq!(cfg_with(&[("port", "0")], "").unwrap().port, 0);
        assert_eq!(cfg_with(&[("port", "65535")], "").unwrap().port, 65535);
    }

    #[test]
    fn refuses_missing_and_bad_paths() {
        assert_eq!(
            cfg_with(&[("db_path", "<absent>")], ""),
            Err(ConfigError::Missing("db_path"))
        );
        assert_eq!(
            cfg_with(&[("ca_crt", "<absent>")], ""),
            Err(ConfigError::Missing("ca_crt"))
        );
        assert_eq!(
            cfg_with(&[("srv_key", "5")], ""),
            Err(ConfigError::Invalid("srv_key"))
        );
        assert_eq!(
            cfg_with(&[("db_path", "\"\\ud800\"")], ""),
            Err(ConfigError::Invalid("db_path"))
        );
    }

    #[test]
    fn json_goes_through_pyjson() {
        // duplicate keys: last wins
        let c = cfg_with(&[], "\"port\": 7000").unwrap();
        assert_eq!(c.port, 7000);
        // NaN port is a Python ValueError analogue
        assert_eq!(
            cfg_with(&[("port", "NaN")], ""),
            Err(ConfigError::Invalid("port"))
        );
        let p = write_cfg("not json");
        assert_eq!(load(&p), Err(ConfigError::Json));
        let _ = std::fs::remove_file(&p);
        let p = write_cfg("[1]");
        assert_eq!(load(&p), Err(ConfigError::Json));
        let _ = std::fs::remove_file(&p);
        assert_eq!(
            load(Path::new("/nonexistent/woven-cfg.json")),
            Err(ConfigError::Read)
        );
    }
}
