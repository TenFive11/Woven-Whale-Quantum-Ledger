//! Key-ID rule (D1): fully match `[A-Za-z][A-Za-z0-9_.-]{0,63}`, and not a Python literal name.

pub fn key_id_conforms(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_alphabetic() {
        return false;
    }
    if !b[1..].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')) {
        return false;
    }
    !matches!(s, "True" | "False" | "None" | "nan" | "inf")
}
