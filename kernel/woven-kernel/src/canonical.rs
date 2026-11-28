//! Writers that reproduce Python's `json.dumps` byte for byte (`ensure_ascii=True`).

use crate::pyjson::PyStr;

/// One JSON value for the writers. `Raw` is already-serialised JSON, copied as is.
#[derive(Clone, Copy, Debug)]
pub enum Field<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Str(&'a PyStr),
    Raw(&'a [u8]),
}

fn push_hex4(out: &mut Vec<u8>, unit: u32) {
    out.extend_from_slice(b"\\u");
    for shift in [12, 8, 4, 0] {
        out.push(b"0123456789abcdef"[((unit >> shift) & 0xf) as usize]);
    }
}

fn push_unicode_escape(out: &mut Vec<u8>, cp: u32) {
    if cp > 0xFFFF {
        let v = cp - 0x10000;
        push_hex4(out, 0xD800 | (v >> 10));
        push_hex4(out, 0xDC00 | (v & 0x3FF));
    } else {
        push_hex4(out, cp);
    }
}

/// A Python string as a JSON string, quotes included.
pub fn write_str(out: &mut Vec<u8>, s: &PyStr) {
    out.push(b'"');
    for &cp in &s.0 {
        match cp {
            0x22 => out.extend_from_slice(b"\\\""),
            0x5c => out.extend_from_slice(b"\\\\"),
            0x0a => out.extend_from_slice(b"\\n"),
            0x0d => out.extend_from_slice(b"\\r"),
            0x09 => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            _ => {}
        }
        if matches!(cp, 0x22 | 0x5c | 0x0a | 0x0d | 0x09 | 0x08 | 0x0c) {
            continue;
        }
        if !(0x20..=0x7e).contains(&cp) { push_unicode_escape(out, cp); continue; } // guard:ensure_ascii
        out.push(cp as u8);
    }
    out.push(b'"');
}

fn write_field(out: &mut Vec<u8>, f: &Field) {
    match f {
        Field::Null => out.extend_from_slice(b"null"),
        Field::Bool(true) => out.extend_from_slice(b"true"),
        Field::Bool(false) => out.extend_from_slice(b"false"),
        Field::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Field::Str(s) => write_str(out, s),
        Field::Raw(r) => out.extend_from_slice(r),
    }
}

fn write_object(fields: &[&(&str, Field)], item_sep: &[u8], key_sep: &[u8]) -> Vec<u8> {
    let mut out = vec![b'{'];
    for (i, (key, value)) in fields.iter().map(|f| (f.0, &f.1)).enumerate() {
        if i > 0 {
            out.extend_from_slice(item_sep);
        }
        write_str(&mut out, &PyStr::from_str(key));
        out.extend_from_slice(key_sep);
        write_field(&mut out, value);
    }
    out.push(b'}');
    out
}

/// `json.dumps(obj, sort_keys=True, separators=(",", ":"))`.
pub fn dumps_sorted_compact(fields: &[(&str, Field)]) -> Vec<u8> {
    let mut sorted: Vec<&(&str, Field)> = fields.iter().collect(); sorted.sort_by(|a, b| a.0.cmp(b.0)); // guard:sort_keys
    write_object(&sorted, b",", b":")
}

/// `json.dumps(obj)`: insertion order, separators `, ` and `: `.
pub fn dumps_default(fields: &[(&str, Field)]) -> Vec<u8> {
    let all: Vec<&(&str, Field)> = fields.iter().collect();
    write_object(&all, b", ", b": ")
}
