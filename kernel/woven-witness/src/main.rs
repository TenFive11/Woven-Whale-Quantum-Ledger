#![forbid(unsafe_code)]

use std::process::ExitCode;

use woven_witness::buildinfo;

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
        ["--witness", _cfg] => {
            eprintln!("woven-witness: --witness is not implemented yet");
            ExitCode::from(2)
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
