//! `woven-strict-diff`: the M3-10 conformance driver of the WOVEN-ED25519-STRICT-1 boundary.
//!
//! Reads one vector per stdin line, tab-separated:
//!   `B <id> <key hex> <msg hex> <sig hex>`                                  (bytes layer)
//!   `T <id> <key text, UTF-8, hex> <msg hex> <sig text, UTF-8, hex>`        (text layer)
//! and prints `<id> <1|0> <REASON>` per line, the boundary's verdict and the specification model's
//! reason code. A malformed input line is a total failure: a message on stderr and exit status 2.
//! `--production` answers through the production path instead: the hex-field rule, key admission
//! (`admit_public_key`) and then the signature clauses `verify` applies (over raw message bytes,
//! since corpus messages are not typed). `--policy`, `--reasons` and `--clauses` print the
//! boundary's tables. Driven by
//! `verification/test_ed25519_strict_rust.py`. Not a verifier for application use: it calls the
//! byte-level `strict::conformance` entry points, which return no `Verified` token.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufWriter, Write};
use std::process::ExitCode;

use woven_kernel::strict::{self, Reason, conformance};

fn unhex(field: &str) -> Option<Vec<u8>> {
    let b = field.as_bytes();
    if !b.len().is_multiple_of(2) || !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    (0..b.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&field[i..i + 2], 16).ok())
        .collect()
}

fn code(result: Result<(), Reason>) -> (u8, &'static str) {
    match result {
        Ok(()) => (1, strict::OK_CODE),
        Err(r) => (0, r.code()),
    }
}

/// The production path: text layer, admission, then the signature clauses.
fn production(text_layer: bool, key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Reason> {
    let (key, sig) = if text_layer {
        let k = std::str::from_utf8(key).map_err(|_| Reason::HexKeyMalformed).and_then(strict::parse_key_hex)?;
        let s = std::str::from_utf8(sig).map_err(|_| Reason::HexSigMalformed).and_then(strict::parse_signature_hex)?;
        (k, s)
    } else {
        (key.to_vec(), sig.to_vec())
    };
    let admitted = strict::admit_public_key(&key)?;
    conformance::verify_admitted_bytes(&admitted, msg, &sig)
}

fn line_result(line: &str, production_path: bool) -> Result<(String, Result<(), Reason>), String> {
    let fields: Vec<&str> = line.split('\t').collect();
    let [kind, id, key, msg, sig] = fields[..] else {
        return Err(format!("expected 5 tab-separated fields, got {}", fields.len()));
    };
    if id.is_empty() {
        return Err("empty vector id".to_string());
    }
    let (Some(key), Some(msg), Some(sig)) = (unhex(key), unhex(msg), unhex(sig)) else {
        return Err(format!("{id}: a field is not hex"));
    };
    let result = match (kind, production_path) {
        ("B", false) => conformance::evaluate_bytes(&key, &msg, &sig),
        ("T", false) => conformance::evaluate_text(&key, &msg, &sig),
        ("B", true) => production(false, &key, &msg, &sig),
        ("T", true) => production(true, &key, &msg, &sig),
        (other, _) => return Err(format!("{id}: unknown layer {other:?}")),
    };
    Ok((id.to_string(), result))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut production_path = false;
    match args.as_slice() {
        [] => {}
        [flag] if flag == "--production" => production_path = true,
        [flag] if flag == "--policy" => {
            let _ = writeln!(out, "{}", strict::POLICY_ID);
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--reasons" => {
            let _ = writeln!(out, "{}", strict::OK_CODE);
            for r in Reason::ALL {
                let _ = writeln!(out, "{}", r.code());
            }
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--clauses" => {
            for (name, r) in strict::CLAUSES {
                let _ = writeln!(out, "{name}\t{}", r.code());
            }
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("usage: woven-strict-diff [--production | --policy | --reasons | --clauses] < vectors");
            return ExitCode::from(2);
        }
    }
    for (n, line) in io::stdin().lock().lines().enumerate() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("woven-strict-diff: line {}: {e}", n + 1);
                return ExitCode::from(2);
            }
        };
        match line_result(&line, production_path) {
            Ok((id, result)) => {
                let (accept, reason) = code(result);
                if writeln!(out, "{id}\t{accept}\t{reason}").is_err() {
                    return ExitCode::from(2);
                }
            }
            Err(e) => {
                eprintln!("woven-strict-diff: line {}: {e}", n + 1);
                return ExitCode::from(2);
            }
        }
    }
    if out.flush().is_err() {
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
