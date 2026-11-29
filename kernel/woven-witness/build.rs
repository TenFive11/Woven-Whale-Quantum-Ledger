#![forbid(unsafe_code)]
//! Records the compiler's `rustc -V` line for `--build-info`.

use std::process::Command;

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(&rustc)
        .arg("-V")
        .output()
        .unwrap_or_else(|e| panic!("run {rustc} -V: {e}"));
    assert!(out.status.success(), "{rustc} -V failed: {}", out.status);
    let version = String::from_utf8(out.stdout).expect("rustc -V is UTF-8");
    println!("cargo:rustc-env=WOVEN_WITNESS_RUSTC={}", version.trim());
    println!("cargo:rerun-if-env-changed=RUSTC");
}
