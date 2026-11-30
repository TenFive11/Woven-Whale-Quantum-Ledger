//! Dependency and source policy for the M2 witness (spec §6, gate 3).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn kernel_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("woven-witness sits in kernel/")
        .to_path_buf()
}

fn read(rel: &str) -> String {
    let path = kernel_dir().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn cargo() -> Command {
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string()));
    cmd.current_dir(kernel_dir());
    cmd
}

fn run(mut cmd: Command) -> String {
    let out = cmd.output().expect("spawn command");
    assert!(
        out.status.success(),
        "{cmd:?} failed: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8 output")
}

fn rs_files(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rs_files(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn every_crate_forbids_unsafe() {
    for root in [
        "woven-kernel/src/lib.rs",
        "woven-diff/src/main.rs",
        "woven-witness/src/lib.rs",
        "woven-witness/src/main.rs",
    ] {
        assert!(
            read(root).contains("#![forbid(unsafe_code)]"),
            "{root} lacks #![forbid(unsafe_code)]"
        );
    }
}

#[test]
fn no_install_default() {
    let mut files = Vec::new();
    rs_files(&kernel_dir().join("woven-witness/src"), &mut files);
    assert!(
        !files.is_empty(),
        "no sources found under woven-witness/src"
    );
    for file in files {
        let text = fs::read_to_string(&file).expect("read source");
        assert!(
            !text.contains("install_default"),
            "{} mentions install_default",
            file.display()
        );
    }
}

#[test]
fn features_match_record() {
    let mut cmd = cargo();
    cmd.args([
        "tree",
        "--locked",
        "-e",
        "features",
        "-p",
        "woven-witness",
        "--prefix",
        "none",
    ]);
    // Path dependencies print their absolute directory; the record names it `<kernel>`.
    let kernel = format!("({}/", kernel_dir().display());
    let actual: BTreeSet<String> = run(cmd)
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .map(|line| line.replace(&kernel, "(<kernel>/"))
        .collect();
    let expected: BTreeSet<String> = read("expected_features.txt")
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect();
    let extra: Vec<_> = actual.difference(&expected).collect();
    let missing: Vec<_> = expected.difference(&actual).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "feature tree differs from expected_features.txt\nextra: {extra:#?}\nmissing: {missing:#?}"
    );
}

#[test]
fn one_ring_no_aws_lc() {
    // `--target all`: a ring or aws-lc behind a platform cfg would not show on the host alone.
    let mut inverse = cargo();
    inverse.args([
        "tree", "--locked", "--target", "all", "-i", "ring", "--prefix", "none",
    ]);
    let rings: BTreeSet<String> = run(inverse)
        .lines()
        .filter(|line| line.starts_with("ring v"))
        .map(|line| {
            line.split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    assert_eq!(
        rings,
        BTreeSet::from(["ring v0.17.14".to_string()]),
        "expected exactly one ring, v0.17.14"
    );

    let mut tree = cargo();
    tree.args(["tree", "--locked", "--target", "all"]);
    let aws: Vec<String> = run(tree)
        .lines()
        .filter(|line| line.contains("aws-lc"))
        .map(String::from)
        .collect();
    assert!(aws.is_empty(), "aws-lc crates in the tree: {aws:#?}");
}

#[test]
fn toolchain_is_1_97_0() {
    let mut cmd = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string()));
    cmd.current_dir(kernel_dir()).arg("-V");
    let version = run(cmd);
    assert!(
        version.starts_with("rustc 1.97.0 "),
        "unexpected toolchain: {version}"
    );
}

#[test]
fn readme_has_tcb() {
    assert!(
        read("README.md")
            .lines()
            .any(|line| line.trim_end() == "## Trusted computing base"),
        "kernel/README.md lacks the '## Trusted computing base' section"
    );
}
