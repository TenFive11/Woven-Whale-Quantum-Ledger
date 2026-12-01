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

/// The bypass findings of one file, `rel` being its path relative to `kernel/`.
fn scan_source(rel: &str, src: &str) -> Vec<String> {
    if rel.starts_with(BOUNDARY_DIR) {
        return Vec::new();
    }
    let toks = tokens(src);
    let mut found = Vec::new();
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

#[test]
fn every_crate_root_forbids_unsafe() {
    let k = kernel_dir();
    let mut roots = Vec::new();
    for krate in ["woven-kernel", "woven-diff", "woven-witness"] {
        for f in ["src/lib.rs", "src/main.rs", "build.rs"] {
            let p = k.join(krate).join(f);
            if p.is_file() {
                roots.push(p);
            }
        }
        let bin = k.join(krate).join("src/bin");
        if bin.is_dir() {
            let mut more = Vec::new();
            rs_files(&bin, &mut more);
            roots.extend(more);
        }
    }
    assert!(roots.iter().any(|p| p.ends_with(CONFORMANCE_BIN)));
    for p in roots {
        let text = fs::read_to_string(&p).expect("read crate root");
        assert!(text.contains("#![forbid(unsafe_code)]"), "{} lacks #![forbid(unsafe_code)]", p.display());
    }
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
    // Inside the boundary module everything is allowed.
    assert!(scan_source("woven-kernel/src/strict/mod.rs", "use curve25519_dalek::scalar::Scalar; k.verify_strict(m, s);").is_empty());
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
