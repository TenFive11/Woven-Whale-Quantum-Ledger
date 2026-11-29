#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use woven_witness::buildinfo;
use woven_witness::config::{self, ConfigError, PinReason};
use woven_witness::server;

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
            eprintln!("{USAGE}");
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

/// Prints one line on stderr, whatever the reason's text holds.
fn fail(reason: &str) -> ExitCode {
    let one_line: String = reason.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    eprintln!("woven-witness: {one_line}");
    ExitCode::from(1)
}

/// `--witness <cfg>`: serves until killed; exits 1 with one line on stderr if it cannot start.
fn witness(path: &Path) -> ExitCode {
    let cfg = match config::load(path) {
        Ok(cfg) => cfg,
        Err(e) => return fail(&format!("config {}: {}", path.display(), config_reason(e))),
    };
    match server::run(cfg) {
        Ok(never) => match never {},
        Err(e) => fail(&e.to_string()),
    }
}
