#![forbid(unsafe_code)]

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use woven_witness::buildinfo;
use woven_witness::config::{self, ConfigError, PinReason};
use woven_witness::server::{self, StartError};
use woven_witness::store::OpenError;

const USAGE: &str = "usage: woven-witness --build-info | --witness <cfg.json>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--build-info"] => {
            for (key, value) in buildinfo::lines() {
                println!("{key}={value}");
            }
            ExitCode::SUCCESS
        }
        ["--witness", cfg] => witness(Path::new(cfg)),
        _ => {
            let _ = writeln!(std::io::stderr(), "{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Why a config does not load, in one line.
fn config_reason(e: ConfigError) -> String {
    match e {
        ConfigError::Read => "cannot read the file".to_string(),
        ConfigError::Json => "not a JSON object".to_string(),
        ConfigError::Missing(key) => format!("missing {key}"),
        ConfigError::Invalid(key) => format!("invalid {key}"),
        ConfigError::PinEntry { index, reason } => {
            let why = match reason {
                PinReason::Malformed => "malformed pin (need 64 lowercase hex)",
                PinReason::Duplicate => "duplicate pin",
                PinReason::BadKeyId => "invalid key id",
            };
            format!("invalid pin_to_key entry {index}: {why}")
        }
        ConfigError::Anchored => "anchor_path is set: this witness is unanchored only".to_string(),
    }
}

/// Prints one line on stderr, whatever the reason's text holds, and exits 1.
fn fail(reason: &str) -> ExitCode {
    fail_with(reason, 1)
}

/// Prints one line on stderr, whatever the reason's text holds, and exits with `code`. The
/// write ignores its error: a stderr that cannot be written (EPIPE) does not turn an exit 3 or
/// exit 1 into a panic (the release profile aborts on panic).
fn fail_with(reason: &str, code: u8) -> ExitCode {
    let one_line: String = reason.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let _ = writeln!(std::io::stderr(), "woven-witness: {one_line}");
    ExitCode::from(code)
}

/// `--witness <cfg>`: serves until killed. If it cannot start: exit 3 for a quarantine at start
/// (spec §12.3: a marker present; or a failed startup barrier, or a synchronous readback that
/// errs or does not read back `3`, whose `quarantined: <reason>` line the store has already
/// printed), else exit 1, each with one line on stderr.
fn witness(path: &Path) -> ExitCode {
    let cfg = match config::load(path) {
        Ok(cfg) => cfg,
        Err(e) => return fail(&format!("config {}: {}", path.display(), config_reason(e))),
    };
    match server::run(cfg) {
        Ok(never) => match never {},
        Err(StartError::Open(OpenError::Quarantined(_))) => ExitCode::from(3),
        Err(e @ StartError::Open(OpenError::MarkerPresent(_))) => fail_with(&e.to_string(), 3),
        Err(e) => fail(&e.to_string()),
    }
}
