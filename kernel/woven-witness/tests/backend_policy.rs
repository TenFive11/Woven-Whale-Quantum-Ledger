//! SEC-EX-2026-001 (RUSTSEC-2026-0620): the curve25519-dalek backend this build uses.
//!
//! Until a patched curve25519-dalek is admitted, research builds use the `serial` backend
//! (`kernel/.cargo/config.toml`) and never AVX-512 or native-CPU code generation. Compiler flags
//! (from the environment or a cargo config) reach every crate of one cargo invocation alike, so
//! the cfgs this test crate was compiled with are the ones curve25519-dalek saw. The build-script
//! outputs in this profile's `build/` directory record the backend each build selected.
//! `kernel/check_backend.py` checks the flag sources and every resolved copy; its tests hold the
//! negative controls.

use std::fs;
use std::path::{Path, PathBuf};

fn kernel_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("woven-witness sits in kernel/")
        .to_path_buf()
}

/// `curve25519_dalek_backend` is set by `--cfg` flags, not declared by this crate.
#[allow(unexpected_cfgs)]
fn compiled_backend_cfgs() -> Vec<&'static str> {
    let mut found = Vec::new();
    if cfg!(curve25519_dalek_backend = "serial") {
        found.push("serial");
    }
    if cfg!(curve25519_dalek_backend = "simd") {
        found.push("simd");
    }
    if cfg!(curve25519_dalek_backend = "fiat") {
        found.push("fiat");
    }
    if cfg!(curve25519_dalek_backend = "avx512") {
        found.push("avx512");
    }
    found
}

#[test]
fn compiled_with_serial_backend_and_no_avx512() {
    assert_eq!(
        compiled_backend_cfgs(),
        vec!["serial"],
        "this build's flags must select curve25519_dalek_backend=\"serial\" and nothing else \
         (kernel/.cargo/config.toml; RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS replace it)"
    );
    let avx512 = [
        cfg!(target_feature = "avx512f"),
        cfg!(target_feature = "avx512ifma"),
        cfg!(target_feature = "avx512vl"),
    ];
    assert_eq!(avx512, [false; 3], "AVX-512 target features are enabled in this build");
}

/// `cargo:rustc-cfg=curve25519_dalek_backend="..."` values in one build-script output.
fn recorded_backends(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            line.strip_prefix("cargo::rustc-cfg=curve25519_dalek_backend=")
                .or_else(|| line.strip_prefix("cargo:rustc-cfg=curve25519_dalek_backend="))
        })
        .map(|value| value.trim().trim_matches('"').to_string())
        .collect()
}

#[test]
fn build_outputs_never_selected_avx512() {
    // The test binary is target/<profile>/deps/backend_policy-<hash>.
    let exe = std::env::current_exe().expect("current_exe");
    let profile = exe
        .parent()
        .and_then(Path::parent)
        .expect("target/<profile>/deps/");
    let mut outputs = Vec::new();
    for entry in fs::read_dir(profile.join("build")).expect("read the profile's build/") {
        let dir = entry.expect("dir entry").path();
        let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if name.starts_with("curve25519-dalek-") && !name.starts_with("curve25519-dalek-derive-") {
            let output = dir.join("output");
            if output.is_file() {
                let text = fs::read_to_string(&output).expect("read build output");
                outputs.push((output, recorded_backends(&text)));
            }
        }
    }
    assert!(
        !outputs.is_empty(),
        "no curve25519-dalek build output under {}",
        profile.display()
    );
    for (path, backends) in &outputs {
        assert!(!backends.is_empty(), "{} records no backend", path.display());
        assert!(
            !backends.iter().any(|b| b == "avx512"),
            "{} selected the avx512 backend",
            path.display()
        );
    }
    assert!(
        outputs.iter().any(|(_, b)| b == &["serial"]),
        "no curve25519-dalek build output under {} selected the serial backend",
        profile.display()
    );
    // Every resolved copy must be in the graph this policy covers: one per locked version.
    let lock = fs::read_to_string(kernel_dir().join("Cargo.lock")).expect("read Cargo.lock");
    let copies = lock.matches("\nname = \"curve25519-dalek\"\n").count();
    assert!(copies >= 1, "Cargo.lock has no curve25519-dalek");
    assert!(
        outputs.iter().filter(|(_, b)| b == &["serial"]).count() >= copies,
        "fewer serial build outputs than resolved curve25519-dalek copies ({copies})"
    );
}

#[test]
fn recorded_backends_parses_both_syntaxes() {
    let text = "cargo:rustc-cfg=curve25519_dalek_bits=\"64\"\n\
                cargo:rustc-cfg=curve25519_dalek_backend=\"simd\"\n\
                cargo::rustc-cfg=curve25519_dalek_backend=\"avx512\"\n";
    assert_eq!(recorded_backends(text), ["simd", "avx512"]);
}
