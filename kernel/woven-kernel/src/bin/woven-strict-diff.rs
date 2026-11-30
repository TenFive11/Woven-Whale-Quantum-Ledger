//! `woven-strict-diff`: the M3-10 conformance driver of the WOVEN-ED25519-STRICT-1 boundary.
//!
//! Reads one vector per stdin line, tab-separated:
//!   `B <id> <key hex> <msg hex> <sig hex>`                                  (bytes layer)
//!   `T <id> <key text, UTF-8, hex> <msg hex> <sig text, UTF-8, hex>`        (text layer)
//! and prints `<id> <1|0> <REASON>` per line, the boundary's verdict and the specification model's
//! reason code. A malformed input line is a total failure: a message on stderr and exit status 2.
//! `--policy`, `--reasons` and `--clauses` print the boundary's tables. Driven by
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

fn line_result(line: &str) -> Result<(String, Result<(), Reason>), String> {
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
    let result = match kind {
        "B" => conformance::evaluate_bytes(&key, &msg, &sig),
        "T" => conformance::evaluate_text(&key, &msg, &sig),
        other => return Err(format!("{id}: unknown layer {other:?}")),
    };
    Ok((id.to_string(), result))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    match args.as_slice() {
        [] => {}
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
            eprintln!("usage: woven-strict-diff [--policy | --reasons | --clauses] < vectors");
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
        match line_result(&line) {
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
