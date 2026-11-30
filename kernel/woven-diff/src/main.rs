#![forbid(unsafe_code)]

mod b64;
mod obs;
mod vector;

use std::io::Write;
use std::process::ExitCode;
use woven_kernel::witness::advance::advance;

fn fail(id: &str, reason: &str) -> ExitCode {
    eprintln!("vector {id}: {reason}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: woven-diff <vectors.jsonl>");
        return ExitCode::from(2);
    }
    let bytes = match std::fs::read(&args[1]) {
        Ok(b) => b,
        Err(e) => return fail("<unknown>", &format!("cannot read {}: {e}", args[1])),
    };
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => return fail("<unknown>", "file is not valid UTF-8"),
    };
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        let v = match vector::parse_line(line) {
            Ok(v) => v,
            Err(e) => {
                let _ = out.flush();
                return fail(&e.id, &e.reason);
            }
        };
        let mut prior = v.initial.clone();
        for (i, req) in v.requests.iter().enumerate() {
            let step = advance(&v.cfg, prior.as_ref(), req);
            let mut obs = obs::observation(&v.id, i, &step);
            obs.push(b'\n');
            if out.write_all(&obs).is_err() {
                return ExitCode::from(2);
            }
            prior = step.watermark_after;
        }
    }
    if out.flush().is_err() {
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
