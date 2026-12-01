//! M3-07 "mandatory boundary": no first-party Rust source outside `woven-kernel/src/strict/` names
//! an Ed25519 verification API, so every application-level signature check goes through
//! `woven_kernel::strict` (whose only token of success, `Verified<T>`, has private fields).
//!
//! The scan is lexical, over every `.rs` file under `kernel/` (`target/` excluded, hidden
//! directories included), with comments and string, byte-string, raw-string and char literals
//! removed and raw identifiers (`r#verify`) read as identifiers. Any other file in a crate's `src/`,
//! `tests/`, `benches/` or `examples/` is a finding. It flags, outside the boundary module:
//! - an identifier of a verification API: `verify` (unless written `strict::verify`, the boundary's
//!   own entry point), `verify_strict`, the prehashed, batch and stream variants, `Verifier`,
//!   `DigestVerifier`, `StreamVerifier`, `VerifyingKey`, ring's `UnparsedPublicKey` and
//!   `VerificationAlgorithm`;
//! - `curve25519_dalek` anywhere (no point arithmetic outside the boundary);
//! - `ed25519_dalek` anywhere but `woven-kernel/src/crypto.rs` (signing only);
//! - `ring::signature` (ring's Ed25519 verifier);
//! - `conformance` (the byte-level test entry points) anywhere but the conformance binary and the
//!   `tests/strict_*.rs` files;
//! - a `#[path = ...]` attribute (it could compile the boundary's file as another module);
//! - `include!`, `include_str!` and `include_bytes!` (code or data from a file the scan does not
//!   read as Rust, including generated code in `OUT_DIR`), except `include_str!` of the lock file
//!   in `woven-witness/src/buildinfo.rs`;
//! - outside `woven-witness/src/tls.rs`: raw signature verification through rustls and its
//!   webpki/ring algorithms (`verify_signature`, `SignatureVerificationAlgorithm`,
//!   `signature_verification_algorithms`, `WebPkiSupportedAlgorithms`, `verify_tls12_signature`,
//!   `verify_tls13_signature`, `ED25519`, `alg_id`, `webpki`) and certificate verifiers
//!   (`WebPki{Client,Server}Verifier`, `{Client,Server}CertVerifier`, `danger`).
//!
//! The file and crate model comes from `cargo metadata` (review M3-07 re-review N-1): the path
//! packages and workspace members are pinned to a reviewed list; every target root of every path
//! package must be a `.rs` file under `kernel/` that the scan reads; every target root that is not
//! a test or bench harness must carry `#![forbid(unsafe_code)]`; and no first-party file may hold
//! the `unsafe` keyword at all (which covers the test roots, some of which are frozen).
//!
//! Named exclusion: TLS certificate verification, in `woven-witness/src/tls.rs` only, is separate
//! from application-level verification by the owner's ruling and is not routed through the
//! boundary. `ring_and_webpki_are_reached_only_through_rustls` checks that no first-party crate
//! depends on ring or rustls-webpki directly.
//!
//! Blind spots (not seen by a lexical scan of first-party files): identifiers built by macros
//! (no first-party macro builds any), procedural and declarative macros of dependencies, code that
//! a dependency's build script generates inside that dependency, and anything not under `kernel/`.
//! The negative controls plant each bypass form, in memory and in a copy of the source tree.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use woven_kernel::pyjson::{self, Value};

fn kernel_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("woven-kernel sits in kernel/").to_path_buf()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Punct(char),
}

fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

fn is_ident_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

/// Identifiers and punctuation of a Rust source, without comments and literals.
fn tokens(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let n = c.len();
    let mut out = Vec::new();
    let mut i = 0;
    // Skip a quoted literal starting at the opening quote `q`; returns the index after it.
    let skip_quoted = |mut j: usize, q: char| -> usize {
        j += 1;
        while j < n {
            if c[j] == '\\' {
                j += 2;
                continue;
            }
            if c[j] == q {
                return j + 1;
            }
            j += 1;
        }
        n
    };
    // Skip a raw string `#*"..."#*` starting at the first `#` or `"`.
    let skip_raw = |mut j: usize| -> usize {
        let mut hashes = 0;
        while j < n && c[j] == '#' {
            hashes += 1;
            j += 1;
        }
        if j >= n || c[j] != '"' {
            return j;
        }
        j += 1;
        while j < n {
            if c[j] == '"' && (0..hashes).all(|h| j + 1 + h < n && c[j + 1 + h] == '#') {
                return j + 1 + hashes;
            }
            j += 1;
        }
        n
    };
    while i < n {
        let ch = c[i];
        if ch == '/' && i + 1 < n && c[i + 1] == '/' {
            while i < n && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && i + 1 < n && c[i + 1] == '*' {
            let mut depth = 1;
            i += 2;
            while i < n && depth > 0 {
                if c[i] == '/' && i + 1 < n && c[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && i + 1 < n && c[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if ch == '"' {
            i = skip_quoted(i, '"');
        } else if ch == '\'' {
            // A char literal ('x', '\n', '\u{..}') or a lifetime ('a, 'static).
            if i + 1 < n && c[i + 1] == '\\' {
                i = skip_quoted(i, '\'');
            } else if i + 2 < n && c[i + 2] == '\'' {
                i += 3;
            } else {
                i += 1;
            }
        } else if is_ident_start(ch) {
            let start = i;
            while i < n && is_ident_char(c[i]) {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            let next = c.get(i).copied();
            match (word.as_str(), next) {
                ("r" | "br" | "cr", Some('"')) => i = skip_raw(i),
                ("r" | "br" | "cr", Some('#')) if c.get(i + 1).is_some_and(|&x| x == '#' || x == '"') => i = skip_raw(i),
                ("r", Some('#')) if c.get(i + 1).is_some_and(|&x| is_ident_start(x)) => {
                    // A raw identifier: r#name is the identifier name.
                    let s = i + 1;
                    i = s;
                    while i < n && is_ident_char(c[i]) {
                        i += 1;
                    }
                    out.push(Tok::Ident(c[s..i].iter().collect()));
                }
                ("b" | "c", Some('"')) => i = skip_quoted(i, '"'),
                ("b", Some('\'')) => i = skip_quoted(i, '\''),
                _ => out.push(Tok::Ident(word)),
            }
        } else if ch.is_ascii_digit() {
            while i < n && is_ident_char(c[i]) {
                i += 1;
            }
        } else {
            if !ch.is_whitespace() {
                out.push(Tok::Punct(ch));
            }
            i += 1;
        }
    }
    out
}

const VERIFY_IDENTS: &[&str] = &[
    "verify",
    "verify_strict",
    "verify_prehashed",
    "verify_prehashed_strict",
    "verify_batch",
    "verify_stream",
    "verify_digest",
    "Verifier",
    "DigestVerifier",
    "StreamVerifier",
    "VerifyingKey",
    "UnparsedPublicKey",
    "VerificationAlgorithm",
];

/// Raw signature verification through rustls and its webpki/ring algorithms, and custom
/// certificate verifiers: allowed in the TLS file only (the named TLS exclusion).
const TLS_IDENTS: &[&str] = &[
    "verify_signature",
    "SignatureVerificationAlgorithm",
    "signature_verification_algorithms",
    "WebPkiSupportedAlgorithms",
    "verify_tls12_signature",
    "verify_tls13_signature",
    "ED25519",
    "alg_id",
    "webpki",
    "WebPkiClientVerifier",
    "WebPkiServerVerifier",
    "ClientCertVerifier",
    "ServerCertVerifier",
    "danger",
];

/// Macros that pull another file into a source. Allowed only as listed: (file, macro).
const INCLUDE_MACROS: &[&str] = &["include", "include_str", "include_bytes"];
const INCLUDE_ALLOWED: &[(&str, &str)] = &[("woven-witness/src/buildinfo.rs", "include_str")];

const BOUNDARY_DIR: &str = "woven-kernel/src/strict/";
const SIGNING_FILE: &str = "woven-kernel/src/crypto.rs";
const CONFORMANCE_BIN: &str = "woven-kernel/src/bin/woven-strict-diff.rs";
const TLS_FILE: &str = "woven-witness/src/tls.rs";

fn conformance_allowed(rel: &str) -> bool {
    rel == CONFORMANCE_BIN
        || (rel.starts_with("woven-kernel/tests/strict_") && rel.ends_with(".rs") && !rel[19..].contains('/'))
}

fn ident(t: Option<&Tok>, name: &str) -> bool {
    matches!(t, Some(Tok::Ident(s)) if s == name)
}

fn punct(t: Option<&Tok>, ch: char) -> bool {
    matches!(t, Some(Tok::Punct(p)) if *p == ch)
}

/// The file that defines the sealed message-type trait and its registry.
const REGISTRY_FILE: &str = "woven-kernel/src/strict/mod.rs";

/// Re-review m-3 residual: inside `strict/` (the only place the private `sealed` module can be
/// named), a `MessageType` implemented by hand needs its supertrait `Sealed`, so it has to write
/// `Sealed`, directly, through an alias or as a macro argument. The identifier is allowed exactly
/// three times, all in `mod.rs`: the trait's definition, the supertrait bound, and the registry
/// macro's one implementation, `impl sealed::Sealed for $name`.
fn sealed_findings(rel: &str, toks: &[Tok]) -> Vec<String> {
    let count = toks.iter().filter(|t| matches!(t, Tok::Ident(s) if s == "Sealed")).count();
    let mut found = Vec::new();
    let allowed = if rel == REGISTRY_FILE { 3 } else { 0 };
    if count != allowed {
        found.push(format!("{rel}: `Sealed` named {count} times, {allowed} allowed (message types are implemented only by the registry macro)"));
    }
    if rel == REGISTRY_FILE {
        let registry_impl = [
            Tok::Ident("impl".into()),
            Tok::Ident("sealed".into()),
            Tok::Punct(':'),
            Tok::Punct(':'),
            Tok::Ident("Sealed".into()),
            Tok::Ident("for".into()),
            Tok::Punct('$'),
            Tok::Ident("name".into()),
        ];
        if !toks.windows(registry_impl.len()).any(|w| w == registry_impl) {
            found.push(format!("{rel}: the registry macro's `impl sealed::Sealed for $name` is missing"));
        }
    }
    found
}

/// The bypass findings of one file, `rel` being its path relative to `kernel/`.
fn scan_source(rel: &str, src: &str) -> Vec<String> {
    let toks = tokens(src);
    let mut found = Vec::new();
    // No first-party file, the boundary included, holds an `unsafe` block, fn, impl or trait
    // (review M3-07 re-review N-1: test and bench roots cannot carry forbid(unsafe_code)).
    if toks.iter().any(|t| matches!(t, Tok::Ident(s) if s == "unsafe")) {
        found.push(format!("{rel}: `unsafe`"));
    }
    if rel.starts_with(BOUNDARY_DIR) {
        found.extend(sealed_findings(rel, &toks));
        return found;
    }
    for (i, t) in toks.iter().enumerate() {
        let Tok::Ident(name) = t else {
            if punct(Some(t), '#') && punct(toks.get(i + 1), '[') && ident(toks.get(i + 2), "path") {
                found.push(format!("{rel}: #[path] attribute"));
            }
            continue;
        };
        let prev = |k: usize| if i >= k { toks.get(i - k) } else { None };
        let qualified_strict = punct(prev(1), ':') && punct(prev(2), ':') && ident(prev(3), "strict");
        if VERIFY_IDENTS.contains(&name.as_str()) && !(name == "verify" && qualified_strict) {
            found.push(format!("{rel}: verification API `{name}`"));
        }
        if TLS_IDENTS.contains(&name.as_str()) && rel != TLS_FILE {
            found.push(format!("{rel}: TLS or raw signature-verification API `{name}` outside {TLS_FILE}"));
        }
        if INCLUDE_MACROS.contains(&name.as_str())
            && punct(toks.get(i + 1), '!')
            && !INCLUDE_ALLOWED.contains(&(rel, name.as_str()))
        {
            found.push(format!("{rel}: `{name}!` (code or data from another file)"));
        }
        if name == "curve25519_dalek" {
            found.push(format!("{rel}: `curve25519_dalek` outside the boundary"));
        }
        if name == "ed25519_dalek" && rel != SIGNING_FILE {
            found.push(format!("{rel}: `ed25519_dalek` outside the boundary and the signer"));
        }
        if name == "ring" && punct(toks.get(i + 1), ':') && punct(toks.get(i + 2), ':') && ident(toks.get(i + 3), "signature") {
            found.push(format!("{rel}: `ring::signature`"));
        }
        if name == "conformance" && !conformance_allowed(rel) {
            found.push(format!("{rel}: `conformance` outside the conformance binary and tests"));
        }
    }
    found
}

/// Every file under `dir`, hidden directories included, `target/` excluded.
fn all_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "target" {
                all_files(&path, found);
            }
        } else {
            found.push(path);
        }
    }
}

fn rs_files(dir: &Path, found: &mut Vec<PathBuf>) {
    let mut all = Vec::new();
    all_files(dir, &mut all);
    found.extend(all.into_iter().filter(|p| p.extension().is_some_and(|e| e == "rs")));
}

/// A file a crate could compile from: under a crate's `src/`, `tests/`, `benches/` or `examples/`.
fn in_source_dir(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    parts.len() >= 3 && ["src", "tests", "benches", "examples"].contains(&parts[1])
}

/// Every finding under a kernel tree, and the number of Rust files scanned. Every `.rs` file is
/// scanned, hidden directories included; any other file in a crate source directory is a finding
/// (it could be `include!`d, and the scan does not read it as Rust).
fn scan_tree(root: &Path) -> (Vec<String>, usize) {
    let mut files = Vec::new();
    all_files(root, &mut files);
    files.sort();
    let mut found = Vec::new();
    let mut n = 0;
    for f in &files {
        let rel = f.strip_prefix(root).expect("under root").to_string_lossy().replace('\\', "/");
        if rel.ends_with(".rs") {
            n += 1;
            let src = fs::read_to_string(f).unwrap_or_else(|e| panic!("read {}: {e}", f.display()));
            found.extend(scan_source(&rel, &src));
        } else if in_source_dir(&rel) {
            found.push(format!("{rel}: a file that is not .rs in a crate source directory"));
        }
    }
    (found, n)
}

#[test]
fn no_verification_api_outside_the_boundary() {
    let (found, n) = scan_tree(&kernel_dir());
    assert!(n >= 40, "only {n} Rust files found under kernel/");
    assert!(found.is_empty(), "VIOLATION:strict_bypass\n{}", found.join("\n"));
}

#[test]
fn the_boundary_is_where_the_scan_expects_it() {
    let k = kernel_dir();
    let boundary = fs::read_to_string(k.join(BOUNDARY_DIR).join("mod.rs")).expect("boundary module");
    assert!(boundary.contains(".verify_strict(msg, &signature)"), "the equation clause no longer calls verify_strict");
    assert!(boundary.contains("pub fn verify<T: MessageType>("), "the boundary's entry point moved");
    let lib = fs::read_to_string(k.join("woven-kernel/src/lib.rs")).expect("lib.rs");
    assert!(lib.contains("pub mod strict;"));
    assert!(k.join(CONFORMANCE_BIN).is_file());
    assert!(k.join(SIGNING_FILE).is_file());
}

fn direct_dependents(package: &str) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = Command::new(cargo)
        .current_dir(kernel_dir())
        .args(["tree", "--locked", "--offline", "--target", "all", "-e", "normal,build", "-i", package, "--prefix", "depth"])
        .output()
        .expect("spawn cargo tree");
    assert!(out.status.success(), "cargo tree failed: {}", String::from_utf8_lossy(&out.stderr));
    let mut names: Vec<String> = String::from_utf8(out.stdout)
        .expect("utf-8")
        .lines()
        .filter_map(|l| l.strip_prefix('1'))
        .filter(|l| !l.starts_with(|c: char| c.is_ascii_digit()))
        .map(|l| l.split_whitespace().next().unwrap_or("").to_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

#[test]
fn ring_and_webpki_are_reached_only_through_rustls() {
    // Review M3-07 I-2: no first-party crate depends on ring or rustls-webpki directly.
    assert_eq!(direct_dependents("ring"), vec!["rustls".to_string(), "rustls-webpki".to_string()]);
    assert_eq!(direct_dependents("rustls-webpki"), vec!["rustls".to_string()]);
    // And only the witness depends on rustls (re-review N-1, probe A's route).
    assert_eq!(direct_dependents("rustls"), vec!["woven-witness".to_string()]);
}

#[test]
fn only_the_boundary_crate_depends_on_the_verification_libraries() {
    assert_eq!(direct_dependents("ed25519-dalek"), vec!["woven-kernel".to_string()]);
    assert_eq!(direct_dependents("curve25519-dalek"), vec!["ed25519-dalek".to_string(), "woven-kernel".to_string()]);
}

// ------------------------------------------------------------------------------ negative controls

const PLANTED: &[(&str, &str)] = &[
    ("method verify", "fn f(k: &K, m: &[u8], s: &S) -> bool { k.verify(m, s).is_ok() }"),
    ("verify_strict", "fn f(k: &K) { let _ = k.verify_strict(b\"m\", &s); }"),
    ("Verifier trait import", "use ed25519_dalek::Verifier;"),
    ("VerifyingKey type", "fn f(_: woven::VerifyingKey) {}"),
    ("raw identifier", "fn f(k: &K) { let _ = k.r#verify(m, s); }"),
    ("bare verify after a use", "use woven_kernel::strict::verify; fn f() { let _ = verify(p, k, m, s); }"),
    ("prehashed", "fn f(k: &K) { k.verify_prehashed(h, None, s) }"),
    ("curve25519_dalek", "use curve25519_dalek::edwards::EdwardsPoint;"),
    ("ed25519_dalek outside crypto.rs", "use ed25519_dalek::SigningKey;"),
    ("ring::signature", "use ring::signature::{self, UnparsedPublicKey};"),
    ("ring::signature spaced", "fn f() { ring :: signature :: ED25519; }"),
    ("conformance misuse", "use woven_kernel::strict::conformance; fn f() { conformance::evaluate_bytes(k, m, s); }"),
    ("path attribute", "#[path = \"../../woven-kernel/src/strict/mod.rs\"] mod copy;"),
    // Review M3-07 I-1: code pulled in from a file the .rs scan does not read.
    ("include of a non-.rs file", "include!(\"sigcheck.inc\");"),
    ("include of generated code", "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));"),
    ("include_str", "const X: &str = include_str!(\"x.txt\");"),
    ("include_bytes", "const X: &[u8] = include_bytes!(\"x.bin\");"),
    ("include, spaced", "include ! (\"sigcheck.inc\");"),
    // Review M3-07 I-2: raw Ed25519 through rustls's re-exported webpki/ring algorithms.
    ("rustls algorithm table", "fn f(pk: &[u8], m: &[u8], s: &[u8]) -> bool { let p = rustls::crypto::ring::default_provider(); \
      p.signature_verification_algorithms.all.iter().filter(|a| a.public_key_alg_id() == rustls::pki_types::alg_id::ED25519) \
      .any(|a| a.verify_signature(pk, m, s).is_ok()) }"),
    ("verify_signature alone", "fn f(a: &A) -> bool { a.verify_signature(pk, m, s).is_ok() }"),
    ("ED25519 algorithm constant", "fn f() { let _ = webpki::ring::ED25519; }"),
    ("SignatureVerificationAlgorithm", "fn f(_: &dyn rustls::pki_types::SignatureVerificationAlgorithm) {}"),
    ("TLS 1.3 signature check", "fn f() { let _ = rustls::crypto::verify_tls13_signature(m, c, d, s); }"),
    ("custom certificate verifier", "use rustls::client::danger::ServerCertVerifier;"),
    // Re-review N-1: forging a `Verified<T>` needs `unsafe`, banned in every first-party file.
    ("unsafe block", "fn f<T>(m: Mirror<T>) -> Verified<T> { unsafe { std::ptr::read(&m as *const _ as *const Verified<T>) } }"),
    ("unsafe impl", "unsafe impl Send for X {}"),
    ("WebPki verifier outside tls.rs", "let v = WebPkiClientVerifier::builder_with_provider(roots, p);"),
];

const BENIGN: &[(&str, &str)] = &[
    ("line comment", "// k.verify(m, s) and VerifyingKey and curve25519_dalek\nfn f() {}"),
    ("block comment", "/* verify_strict /* nested Verifier */ ring::signature */ fn f() {}"),
    ("string", "fn f() { let _ = \"k.verify(m, s) \\\" VerifyingKey\"; }"),
    ("raw string", "fn f() { let _ = r#\"verify(\"x\") Verifier\"#; }"),
    ("byte string", "fn f() { let _ = b\"verify_strict\"; }"),
    ("char and lifetime", "fn f<'a>(x: &'a str) -> char { let _ = x; '\"' }"),
    ("the boundary's entry point", "fn f() { let _ = strict::verify(p, &k, m, &s); }"),
    ("cached entry point", "fn f() { let _ = strict::verify_cached(p, &mut c, &k, m, &s); }"),
    ("the forbid attribute itself", "#![forbid(unsafe_code)]\nfn f() {}"),
    ("signing key derivation", "fn f(s: &SigningKey) -> [u8; 32] { s.verifying_key().to_bytes() }"),
    ("ring hash for the pin", "use rustls::crypto::ring::default_provider;"),
];

#[test]
fn negative_controls_each_planted_bypass_is_caught() {
    for (what, src) in PLANTED {
        let found = scan_source("woven-witness/src/planted.rs", src);
        assert!(!found.is_empty(), "planted bypass not caught: {what}: {src}");
    }
}

#[test]
fn negative_controls_benign_text_is_not_flagged() {
    for (what, src) in BENIGN {
        let found = scan_source("woven-witness/src/benign.rs", src);
        assert!(found.is_empty(), "false positive: {what}: {found:?}");
    }
}

#[test]
fn negative_controls_allowances_are_per_file() {
    let signer = "use ed25519_dalek::{Signer, SigningKey};";
    assert!(scan_source(SIGNING_FILE, signer).is_empty());
    assert!(!scan_source("woven-kernel/src/witness/handler.rs", signer).is_empty());
    let conf = "use woven_kernel::strict::conformance;";
    assert!(scan_source(CONFORMANCE_BIN, conf).is_empty());
    assert!(scan_source("woven-kernel/tests/strict_corpus.rs", conf).is_empty());
    assert!(!scan_source("woven-kernel/tests/handler.rs", conf).is_empty());
    assert!(!scan_source("woven-kernel/tests/strict_x/inner.rs", conf).is_empty());
    // The conformance binary may name the conformance entry points, not a verification API.
    assert!(!scan_source(CONFORMANCE_BIN, "fn f(k: &K) { k.verify_strict(m, s); }").is_empty());
    // TLS identifiers are allowed in the TLS file only.
    let tls = "let v = WebPkiClientVerifier::builder_with_provider(roots, p); cfg.with_client_cert_verifier(v);";
    assert!(scan_source(TLS_FILE, tls).is_empty());
    assert!(!scan_source("woven-witness/src/server.rs", tls).is_empty());
    // The witness's one include_str! (the lock file, for --build-info) is allowed there only.
    let lock = "const CARGO_LOCK: &str = include_str!(\"../../Cargo.lock\");";
    assert!(scan_source("woven-witness/src/buildinfo.rs", lock).is_empty());
    assert!(!scan_source("woven-witness/src/server.rs", lock).is_empty());
    assert!(!scan_source("woven-witness/src/buildinfo.rs", "include!(\"x.inc\");").is_empty());
    // Inside the boundary module the identifier rules do not apply (the `unsafe` and `Sealed` rules do).
    assert!(scan_source("woven-kernel/src/strict/clauses.rs", "use curve25519_dalek::scalar::Scalar; k.verify_strict(m, s);").is_empty());
}

fn copy_sources(from: &Path, to: &Path) {
    let mut files = Vec::new();
    rs_files(from, &mut files);
    for f in files {
        let rel = f.strip_prefix(from).unwrap();
        let dest = to.join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(&f, &dest).unwrap();
    }
}

#[test]
fn negative_controls_planted_in_a_copy_of_the_tree() {
    let tmp = std::env::temp_dir().join(format!("woven-strict-no-bypass-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    copy_sources(&kernel_dir(), &tmp);
    let (clean, n) = scan_tree(&tmp);
    assert!(n >= 40 && clean.is_empty(), "the unplanted copy must scan clean: {clean:?}");
    let cases = [
        ("woven-witness/src/server.rs", "\nfn planted(k: &VerifyingKey, m: &[u8], s: &Signature) -> bool { k.verify_strict(m, s).is_ok() }\n"),
        ("woven-kernel/src/witness/handler.rs", "\nuse ed25519_dalek::Verifier;\n"),
        ("woven-kernel/src/bin/woven-strict-diff.rs", "\nfn planted() { curve25519_dalek::scalar::Scalar::ZERO; }\n"),
        ("woven-diff/src/main.rs", "\nfn planted() { woven_kernel::strict::conformance::evaluate_bytes(b\"\", b\"\", b\"\"); }\n"),
        // Review M3-07 I-2, the reviewer's probe in server.rs.
        ("woven-witness/src/server.rs", "\npub fn probe_tls_lib_ed25519(pk: &[u8], m: &[u8], s: &[u8]) -> bool {\n    let p = rustls::crypto::ring::default_provider();\n    p.signature_verification_algorithms\n        .all\n        .iter()\n        .filter(|a| a.public_key_alg_id() == rustls::pki_types::alg_id::ED25519)\n        .any(|a| a.verify_signature(pk, m, s).is_ok())\n}\n"),
    ];
    for (rel, plant) in cases {
        let path = tmp.join(rel);
        let original = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("{original}{plant}")).unwrap();
        let (found, _) = scan_tree(&tmp);
        assert!(found.iter().any(|f| f.starts_with(rel)), "planted bypass in {rel} not caught: {found:?}");
        fs::write(&path, original).unwrap();
    }
    // Review M3-07 I-1, the reviewer's probe: handler.rs includes a non-.rs file holding a direct
    // dalek verification. Both the include! and the file are findings; so is a hidden directory.
    let handler = tmp.join("woven-kernel/src/witness/handler.rs");
    let original = fs::read_to_string(&handler).unwrap();
    fs::write(&handler, format!("{original}\ninclude!(\"sigcheck.inc\");\n")).unwrap();
    let inc = tmp.join("woven-kernel/src/witness/sigcheck.inc");
    fs::write(&inc, "pub fn probe_include_verify(pk: &[u8; 32], m: &[u8], s: &[u8; 64]) -> bool {\n    match ed25519_dalek::VerifyingKey::from_bytes(pk) {\n        Ok(k) => k.verify_strict(m, &ed25519_dalek::Signature::from_bytes(s)).is_ok(),\n        Err(_) => false,\n    }\n}\n").unwrap();
    let (found, _) = scan_tree(&tmp);
    assert!(found.iter().any(|f| f.starts_with("woven-kernel/src/witness/handler.rs") && f.contains("include")), "include! not caught: {found:?}");
    assert!(found.iter().any(|f| f.starts_with("woven-kernel/src/witness/sigcheck.inc")), "sigcheck.inc not caught: {found:?}");
    fs::write(&handler, original).unwrap();
    fs::remove_file(&inc).unwrap();
    let hidden = tmp.join("woven-witness/src/.hidden/planted.rs");
    fs::create_dir_all(hidden.parent().unwrap()).unwrap();
    fs::write(&hidden, "fn planted(k: &K) { k.verify_strict(m, s); }\n").unwrap();
    let (found, _) = scan_tree(&tmp);
    assert!(found.iter().any(|f| f.starts_with("woven-witness/src/.hidden/planted.rs")), "hidden directory not scanned: {found:?}");
    fs::remove_dir_all(hidden.parent().unwrap()).unwrap();
    let (after, _) = scan_tree(&tmp);
    assert!(after.is_empty());
    let _ = fs::remove_dir_all(&tmp);
}

// ------------------------------------------------------------------------------ workspace (N-1)

/// Every file under `from`, `target/` excluded, copied to `to` (manifests and lock included).
fn copy_tree(from: &Path, to: &Path) {
    let mut files = Vec::new();
    all_files(from, &mut files);
    for f in files {
        let dest = to.join(f.strip_prefix(from).unwrap());
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(&f, &dest).unwrap();
    }
}

/// The workspace's path packages, pinned: adding a member or a path dependency fails here until
/// it is reviewed and listed (review M3-07 re-review N-1).
const EXPECTED_PACKAGES: &[&str] = &["woven-diff", "woven-kernel", "woven-witness"];

fn text_of(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Str(s)) => Some(s.0.iter().filter_map(|&c| char::from_u32(c)).collect()),
        _ => None,
    }
}

/// `cargo metadata` of `root`. The real tree is read `--locked --offline`. A planted copy is read
/// unlocked (its lock changes), with every proxy pointed at a closed port so that nothing leaves
/// the machine: only local `file://` git sources resolve, and the registry is already locked.
fn cargo_metadata(root: &Path, locked: bool) -> Result<Value, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(root).args(["metadata", "--format-version", "1"]);
    if locked {
        cmd.args(["--locked", "--offline"]);
    } else {
        for var in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "CARGO_HTTP_PROXY"] {
            cmd.env(var, "http://127.0.0.1:9");
        }
    }
    let out = cmd.output().map_err(|e| format!("spawn cargo metadata: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo metadata failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    pyjson::loads(&String::from_utf8_lossy(&out.stdout)).map_err(|e| format!("cargo metadata JSON: {e:?}"))
}

/// The only source a package outside the workspace may come from (re-review N-2): not git, not a
/// path outside the workspace, not another or a local registry.
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// The only packages that may depend on the boundary crate, by any kind of edge.
const KERNEL_DEPENDENTS: &[&str] = &["woven-diff", "woven-witness"];

/// `[patch]` and `[replace]` (as tables, array tables or dotted keys) in a manifest or cargo config.
fn patch_or_replace(text: &str) -> Option<&'static str> {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim().trim_start_matches('[').trim_start();
        for key in ["patch", "replace"] {
            if let Some(rest) = line.strip_prefix(key)
                && (rest.starts_with(['.', ']', '=', ' ', '"']) || rest.is_empty())
            {
                return Some(key);
            }
        }
    }
    None
}

/// `[patch]` and `[replace]` in every `Cargo.toml` under `root` and in every cargo config file
/// cargo would read for a build in `root`: `.cargo/config(.toml)` in `root` and each ancestor, and
/// in `CARGO_HOME`.
fn manifest_findings(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut files = Vec::new();
    all_files(root, &mut files);
    let mut configs: Vec<PathBuf> = files.into_iter().filter(|f| f.file_name().is_some_and(|n| n == "Cargo.toml")).collect();
    for dir in root.ancestors() {
        configs.push(dir.join(".cargo/config.toml"));
        configs.push(dir.join(".cargo/config"));
    }
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")));
    if let Some(home) = home {
        configs.push(home.join("config.toml"));
        configs.push(home.join("config"));
    }
    configs.sort();
    configs.dedup();
    for f in configs {
        if let Ok(text) = fs::read_to_string(&f)
            && let Some(key) = patch_or_replace(&text)
        {
            let kind = if f.file_name().is_some_and(|n| n == "Cargo.toml") { "manifest" } else { "cargo config" };
            found.push(format!("{} ({kind}): a [{key}] section overrides a dependency's source", f.display()));
        }
    }
    found
}

/// Every `source` in `Cargo.lock` is crates.io, and a package without one is a reviewed path package.
fn lock_findings(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(lock) = fs::read_to_string(root.join("Cargo.lock")) else {
        return vec!["no Cargo.lock".to_string()];
    };
    for block in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block.lines().find_map(|l| l.strip_prefix(key).map(|v| v.trim().trim_start_matches('=').trim().trim_matches('"').to_string()))
        };
        let name = field("name ").unwrap_or_default();
        match field("source ") {
            Some(src) if src == CRATES_IO => {}
            Some(src) => found.push(format!("Cargo.lock: package {name}: source {src} is not crates.io")),
            None if EXPECTED_PACKAGES.contains(&name.as_str()) => {}
            None => found.push(format!("Cargo.lock: package {name}: a path package not in the reviewed list")),
        }
    }
    found
}

/// `#![forbid(unsafe_code)]` among the file's leading inner attributes: the crate-level
/// attributes before the first item (comments and doc comments are not tokens). An attribute in a
/// nested module, in a macro body or after an item does not count.
fn forbids_unsafe(src: &str) -> bool {
    let toks = tokens(src);
    let want = [
        Tok::Punct('#'),
        Tok::Punct('!'),
        Tok::Punct('['),
        Tok::Ident("forbid".into()),
        Tok::Punct('('),
        Tok::Ident("unsafe_code".into()),
        Tok::Punct(')'),
        Tok::Punct(']'),
    ];
    let mut i = 0;
    while toks.get(i) == Some(&Tok::Punct('#')) && toks.get(i + 1) == Some(&Tok::Punct('!')) && toks.get(i + 2) == Some(&Tok::Punct('[')) {
        // The end of this inner attribute: the `]` that balances its `[`.
        let mut depth = 0;
        let mut j = i + 2;
        while j < toks.len() {
            match toks[j] {
                Tok::Punct('[') => depth += 1,
                Tok::Punct(']') => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            j += 1;
        }
        if toks[i..=j.min(toks.len() - 1)] == want {
            return true;
        }
        i = j + 1;
    }
    false
}

/// Every finding about the workspace's packages and targets, from `cargo metadata`, plus the
/// source scan of the tree:
/// - the path packages (`source` null: workspace members and path dependencies) and the workspace
///   members are exactly `EXPECTED_PACKAGES`;
/// - every target of every path package (library, binaries, tests, benches, examples, build
///   script) has a `src_path` that is a `.rs` file under the scanned root, outside `target/`, so
///   the scan reads it;
/// - every such target root that is not a test or bench harness (`lib`, `bin`, `proc-macro`,
///   `example`, `custom-build`, ...) carries `#![forbid(unsafe_code)]`. Test and bench roots are
///   held by the scan's `unsafe` rule instead: `woven-diff/tests/cli.rs` is hash-frozen (M1), and
///   the existing tests are not edited.
fn workspace_findings(root: &Path, locked: bool) -> Vec<String> {
    let root = fs::canonicalize(root).expect("canonical root");
    let mut found = scan_tree(&root).0;
    found.extend(manifest_findings(&root));
    let meta = match cargo_metadata(&root, locked) {
        Ok(m) => m,
        Err(e) => {
            found.push(e);
            return found;
        }
    };
    let Some(Value::Array(packages)) = meta.get("packages") else { panic!("no packages") };
    let mut path_pkgs = Vec::new();
    let mut names_by_id = std::collections::BTreeMap::new();
    for pkg in packages {
        let name = text_of(pkg.get("name")).expect("package name");
        names_by_id.insert(text_of(pkg.get("id")).expect("package id"), name.clone());
        if !matches!(pkg.get("source"), Some(Value::Null)) {
            let source = text_of(pkg.get("source")).unwrap_or_default();
            if source != CRATES_IO {
                found.push(format!("package {name}: source {source} is not the crates.io registry"));
            }
            continue;
        }
        path_pkgs.push(name.clone());
        let Some(Value::Array(targets)) = pkg.get("targets") else { panic!("no targets") };
        for target in targets {
            let src = PathBuf::from(text_of(target.get("src_path")).expect("src_path"));
            let Some(Value::Array(kinds)) = target.get("kind") else { panic!("no kind") };
            let kinds: Vec<String> = kinds.iter().filter_map(|k| text_of(Some(k))).collect();
            let shown = src.display().to_string();
            let src = match fs::canonicalize(&src) {
                Ok(p) => p,
                Err(e) => {
                    found.push(format!("package {name}: target root {shown}: {e}"));
                    continue;
                }
            };
            let scanned = src.starts_with(&root)
                && src.extension().is_some_and(|e| e == "rs")
                && !src.strip_prefix(&root).unwrap().components().any(|c| c.as_os_str() == "target");
            if !scanned {
                found.push(format!("package {name}: target root {shown} is not a .rs file the scan reads"));
                continue;
            }
            let harness = kinds.iter().all(|k| k == "test" || k == "bench");
            let text = fs::read_to_string(&src).unwrap_or_default();
            if !harness && !forbids_unsafe(&text) {
                found.push(format!("package {name}: target root {shown} ({}) lacks #![forbid(unsafe_code)]", kinds.join(",")));
            }
        }
    }
    path_pkgs.sort();
    if path_pkgs != EXPECTED_PACKAGES {
        found.push(format!("path packages {path_pkgs:?} differ from the reviewed list {EXPECTED_PACKAGES:?}"));
    }
    let Some(Value::Array(members)) = meta.get("workspace_members") else { panic!("no workspace_members") };
    let mut members: Vec<String> = members
        .iter()
        .filter_map(|m| text_of(Some(m)))
        .map(|id| names_by_id.get(&id).cloned().unwrap_or(id))
        .collect();
    members.sort();
    if members != EXPECTED_PACKAGES {
        found.push(format!("workspace members {members:?} differ from the reviewed list {EXPECTED_PACKAGES:?}"));
    }
    // Who depends on woven-kernel, by any edge (normal, build, dev), from the resolved graph.
    let kernel_ids: Vec<&String> = names_by_id.iter().filter(|(_, n)| n.as_str() == "woven-kernel").map(|(id, _)| id).collect();
    let Some(Value::Array(nodes)) = meta.get("resolve").and_then(|r| r.get("nodes")) else { panic!("no resolve graph") };
    let mut dependents = Vec::new();
    for node in nodes {
        let Some(Value::Array(deps)) = node.get("dependencies") else { continue };
        if deps.iter().filter_map(|d| text_of(Some(d))).any(|d| kernel_ids.contains(&&d)) {
            let id = text_of(node.get("id")).unwrap_or_default();
            dependents.push(names_by_id.get(&id).cloned().unwrap_or(id));
        }
    }
    dependents.sort();
    dependents.dedup();
    if dependents != KERNEL_DEPENDENTS {
        found.push(format!("woven-kernel dependents {dependents:?} differ from the reviewed list {KERNEL_DEPENDENTS:?}"));
    }
    found.extend(lock_findings(&root));
    found
}

#[test]
fn workspace_is_pinned_and_every_target_root_is_scanned_safe_rust() {
    let found = workspace_findings(&kernel_dir(), true);
    assert!(found.is_empty(), "VIOLATION:strict_bypass\n{}", found.join("\n"));
    let meta = cargo_metadata(&kernel_dir(), true).expect("cargo metadata");
    let Some(Value::Array(packages)) = meta.get("packages") else { panic!() };
    let targets: usize = packages
        .iter()
        .filter(|p| matches!(p.get("source"), Some(Value::Null)))
        .map(|p| match p.get("targets") { Some(Value::Array(t)) => t.len(), _ => 0 })
        .sum();
    assert!(targets >= 20, "only {targets} targets in the workspace");
}

fn add_member(root: &Path, name: &str, manifest: &str, files: &[(&str, &str)]) {
    let ws = root.join("Cargo.toml");
    let text = fs::read_to_string(&ws).unwrap();
    let text = text.replacen("\"woven-witness\"]", &format!("\"woven-witness\", \"{name}\"]"), 1);
    fs::write(&ws, text).unwrap();
    let dir = root.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("Cargo.toml"), manifest).unwrap();
    for (rel, body) in files {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
}

/// Review M3-07 re-review N-1, probe A: a member whose library root is not a .rs file, verifying
/// Ed25519 through rustls's algorithm table.
const PROBE_A_MANIFEST: &str = "[package]\nname = \"woven-sigutil\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n[lib]\npath = \"code/lib.txt\"\n\n[dependencies]\nrustls = { workspace = true }\n";
const PROBE_A_LIB: &str = "#![forbid(unsafe_code)]\npub fn check(pk: &[u8], m: &[u8], s: &[u8]) -> bool {\n    let p = rustls::crypto::ring::default_provider();\n    p.signature_verification_algorithms\n        .all\n        .iter()\n        .filter(|a| a.public_key_alg_id() == rustls::pki_types::alg_id::ED25519)\n        .any(|a| a.verify_signature(pk, m, s).is_ok())\n}\n";
/// Probe B: a member without `forbid(unsafe_code)` that forges `Verified<T>` with `ptr::read`.
const PROBE_B_MANIFEST: &str = "[package]\nname = \"woven-forge\"\nversion = \"0.1.0\"\nedition = \"2024\"\npublish = false\n\n[dependencies]\nwoven-kernel = { path = \"../woven-kernel\" }\n";
const PROBE_B_LIB: &str = "use woven_kernel::strict::{MessageType, Policy, TypedMessage, Verified};\nstruct Mirror<T: MessageType> {\n    policy: Policy,\n    key: [u8; 32],\n    message: TypedMessage<T>,\n}\npub fn forge<T: MessageType>(key: [u8; 32], message: TypedMessage<T>) -> Verified<T> {\n    let m = std::mem::ManuallyDrop::new(Mirror { policy: Policy::Strict1, key, message });\n    unsafe { std::ptr::read(&*m as *const Mirror<T> as *const Verified<T>) }\n}\n";

#[test]
fn negative_controls_new_workspace_members_and_target_roots() {
    let tmp = std::env::temp_dir().join(format!("woven-strict-members-{}", std::process::id()));
    let fresh = |tmp: &Path| {
        let _ = fs::remove_dir_all(tmp);
        copy_tree(&kernel_dir(), tmp);
    };
    fresh(&tmp);
    assert_eq!(workspace_findings(&tmp, false), Vec::<String>::new(), "the unplanted copy must be clean");
    // Probe A.
    add_member(&tmp, "woven-sigutil", PROBE_A_MANIFEST, &[("code/lib.txt", PROBE_A_LIB)]);
    let found = workspace_findings(&tmp, false);
    assert!(found.iter().any(|f| f.contains("woven-sigutil")), "probe A (non-.rs library root) not caught: {found:?}");
    // Probe B.
    fresh(&tmp);
    add_member(&tmp, "woven-forge", PROBE_B_MANIFEST, &[("src/lib.rs", PROBE_B_LIB)]);
    let found = workspace_findings(&tmp, false);
    assert!(found.iter().any(|f| f.contains("woven-forge") && f.contains("forbid")), "probe B (no forbid) not caught: {found:?}");
    assert!(found.iter().any(|f| f.contains("woven-forge") && f.contains("`unsafe`")), "probe B (unsafe block) not caught: {found:?}");
    // A new binary target in a pinned member, without forbid(unsafe_code).
    fresh(&tmp);
    fs::write(tmp.join("woven-witness/src/bin/planted.rs"), "fn main() {}\n").unwrap_or_else(|_| {
        fs::create_dir_all(tmp.join("woven-witness/src/bin")).unwrap();
        fs::write(tmp.join("woven-witness/src/bin/planted.rs"), "fn main() {}\n").unwrap();
    });
    let found = workspace_findings(&tmp, false);
    assert!(found.iter().any(|f| f.contains("planted.rs") && f.contains("forbid")), "a target root without forbid not caught: {found:?}");
    let _ = fs::remove_dir_all(&tmp);
}

// ------------------------------------------------------------------------------ sources (N-2)

fn git_repo(dir: &Path, files: &[(&str, &str)]) {
    for (rel, body) in files {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    for args in [&["init", "-q"][..], &["add", "-A"], &["-c", "user.email=probe@invalid", "-c", "user.name=probe", "commit", "-qm", "probe"]] {
        let ok = Command::new("git").current_dir(dir).args(args).status().expect("spawn git").success();
        assert!(ok, "git {args:?} in {}", dir.display());
    }
}

fn add_dependency(manifest: &Path, line: &str) {
    let text = fs::read_to_string(manifest).unwrap();
    let text = text.replacen("[dependencies]\n", &format!("[dependencies]\n{line}\n"), 1);
    fs::write(manifest, text).unwrap();
}

/// The fix-2 re-review's probe: a git-sourced crate that mints `Verified<T>` with `unsafe`.
const GITFORGE_LIB: &str = "use woven_kernel::strict::{MessageType, Policy, TypedMessage, Verified};\nstruct Mirror<T: MessageType> { policy: Policy, key: [u8; 32], message: TypedMessage<T> }\npub fn mint<T: MessageType>(key: [u8; 32], message: TypedMessage<T>) -> Verified<T> {\n    let m = std::mem::ManuallyDrop::new(Mirror { policy: Policy::Strict1, key, message });\n    unsafe { std::ptr::read(&*m as *const Mirror<T> as *const Verified<T>) }\n}\n";

#[test]
fn negative_controls_non_registry_sources_patch_and_replace() {
    let base = std::env::temp_dir().join(format!("woven-strict-sources-{}", std::process::id()));
    let ws = base.join("kernel");
    let fresh = || {
        let _ = fs::remove_dir_all(&base);
        copy_tree(&kernel_dir(), &ws);
    };
    // 1. Re-review N-2: git crate + [patch] unifying its woven-kernel with the workspace's.
    fresh();
    let stub = base.join("wk-git");
    git_repo(&stub, &[("Cargo.toml", "[package]\nname = \"woven-kernel\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n"), ("src/lib.rs", "\n")]);
    let forge = base.join("gitforge");
    let forge_manifest = format!("[package]\nname = \"gitforge\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\nwoven-kernel = {{ git = \"file://{}\" }}\n", stub.display());
    git_repo(&forge, &[("Cargo.toml", &forge_manifest), ("src/lib.rs", GITFORGE_LIB)]);
    add_dependency(&ws.join("woven-diff/Cargo.toml"), &format!("gitforge = {{ git = \"file://{}\" }}", forge.display()));
    let ws_manifest = ws.join("Cargo.toml");
    let text = fs::read_to_string(&ws_manifest).unwrap();
    fs::write(&ws_manifest, format!("{text}\n[patch.\"file://{}\"]\nwoven-kernel = {{ path = \"woven-kernel\" }}\n", stub.display())).unwrap();
    let found = workspace_findings(&ws, false);
    assert!(found.iter().any(|f| f.contains("gitforge") && f.contains("source")), "git source not caught: {found:?}");
    assert!(found.iter().any(|f| f.contains("[patch")), "[patch] not caught: {found:?}");
    assert!(found.iter().any(|f| f.contains("woven-kernel") && f.contains("dependents")), "woven-kernel dependent not caught: {found:?}");
    // 2. A path dependency outside the workspace (and outside the scanned tree).
    fresh();
    let evil = base.join("evil-dep");
    fs::create_dir_all(evil.join("src")).unwrap();
    fs::write(evil.join("Cargo.toml"), "[package]\nname = \"evil-dep\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n").unwrap();
    fs::write(evil.join("src/lib.rs"), "pub fn f() -> u8 { unsafe { core::mem::zeroed() } }\n").unwrap();
    add_dependency(&ws.join("woven-diff/Cargo.toml"), "evil-dep = { path = \"../../evil-dep\" }");
    let found = workspace_findings(&ws, false);
    assert!(found.iter().any(|f| f.contains("evil-dep")), "path dependency outside the workspace not caught: {found:?}");
    // 3. [replace] in the workspace manifest, and [patch] in a cargo config inside the tree.
    fresh();
    let text = fs::read_to_string(&ws_manifest).unwrap();
    fs::write(&ws_manifest, format!("{text}\n[replace]\n\"sha2:0.11.1\" = {{ path = \"../sha2-fork\" }}\n")).unwrap();
    let found = workspace_findings(&ws, false);
    assert!(found.iter().any(|f| f.contains("[replace]")), "[replace] not caught: {found:?}");
    fresh();
    let config = ws.join(".cargo/config.toml");
    let text = fs::read_to_string(&config).unwrap_or_default();
    fs::write(&config, format!("{text}\n[patch.crates-io]\nsha2 = {{ path = \"../sha2-fork\" }}\n")).unwrap();
    let found = workspace_findings(&ws, false);
    assert!(found.iter().any(|f| f.contains("[patch") && f.contains("config")), "[patch] in a cargo config not caught: {found:?}");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn forbid_must_be_a_leading_crate_attribute() {
    // Fix-2 re-review Minor: the attribute counts only among the file's leading inner attributes.
    for (what, src) in [
        ("first", "#![forbid(unsafe_code)]\nfn main() {}"),
        ("after a doc comment and another inner attribute", "//! Root.\n#![allow(dead_code)]\n#![forbid(unsafe_code)]\nfn main() {}"),
    ] {
        assert!(forbids_unsafe(src), "rejected: {what}");
    }
    for (what, src) in [
        ("inside a nested module", "mod inner {\n    #![forbid(unsafe_code)]\n}\nfn main() {}"),
        ("inside a macro that is never invoked", "macro_rules! m { () => { #![forbid(unsafe_code)] } }\nfn main() {}"),
        ("after an item", "use std::fs;\n#![forbid(unsafe_code)]\nfn main() {}"),
        ("in a comment", "// #![forbid(unsafe_code)]\nfn main() {}"),
        ("absent", "fn main() {}"),
    ] {
        assert!(!forbids_unsafe(src), "accepted: {what}");
    }
}

// ------------------------------------------------------------------------------ registry (m-3)

/// The fix-2 re-review's residual: code inside `strict/` implementing the sealed trait by hand,
/// outside the `message_types!` registry, sharing `VOTE/v1` with the registry's `TestVote`.
const HAND_DUP: &str = "pub struct HandDup;\nimpl super::sealed::Sealed for HandDup {}\nimpl MessageType for HandDup {\n    const TYPE_TAG: &'static str = \"VOTE\";\n    const VERSION: u32 = 1;\n}\n";

#[test]
fn negative_controls_hand_written_message_types_inside_the_boundary() {
    for (rel, src) in [
        ("woven-kernel/src/strict/tests.rs", HAND_DUP.to_string()),
        ("woven-kernel/src/strict/tests.rs", "use super::sealed::Sealed as S;\nstruct X;\nimpl S for X {}\n".to_string()),
        ("woven-kernel/src/strict/extra.rs", "macro_rules! seal { ($t:path, $x:ident) => { impl $t for $x {} } }\nseal!(super::sealed::Sealed, X);\n".to_string()),
    ] {
        let found = scan_source(rel, &src);
        assert!(found.iter().any(|f| f.contains("Sealed")), "hand-written implementation not caught in {rel}: {found:?}");
    }
    // In mod.rs, one more mention than the registry's three is a finding.
    let k = kernel_dir();
    let boundary = fs::read_to_string(k.join(BOUNDARY_DIR).join("mod.rs")).unwrap();
    assert!(scan_source("woven-kernel/src/strict/mod.rs", &boundary).is_empty());
    let planted = format!("{boundary}\n{}", HAND_DUP.replace("super::sealed", "sealed"));
    let found = scan_source("woven-kernel/src/strict/mod.rs", &planted);
    assert!(found.iter().any(|f| f.contains("Sealed")), "hand-written implementation in mod.rs not caught: {found:?}");
}
