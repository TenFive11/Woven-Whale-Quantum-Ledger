#!/usr/bin/env bash
# CI-FETCH reproduction (2026-12-06): RED, then GREEN, of the hosted-CI cargo cache gap.
# A fresh CARGO_HOME stands in for a fresh hosted runner. RED fills it only with
# `cargo build --locked --release` (what kernel.yml and crypto.yml did before 6f5a3c7);
# GREEN adds `cargo fetch --locked` (the step 6f5a3c7 adds). Between the two, only the
# fetch changes. The repository tree is not modified: the cargo home and the target
# directory live under $1.
# Usage: docs/research/probes/ci-fetch/reproduce.sh <empty scratch dir> <log dir>
set -u
work=$(realpath "$1"); logs=$(realpath "$2")
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
export CARGO_HOME="$work/cargo-home" CARGO_TARGET_DIR="$work/target"
mkdir -p "$CARGO_HOME" "$CARGO_TARGET_DIR" "$logs"
count() { find "$CARGO_HOME/registry/cache" -name '*.crate' 2>/dev/null | wc -l; }
phase() {  # $1 = red | green
  ( cd "$repo/kernel" && cargo test --locked -p woven-kernel --test strict_no_bypass ) \
    >"$logs/$1_strict_no_bypass.out" 2>&1; echo "strict_no_bypass rc=$?" >>"$logs/$1_rc.txt"
  ( cd "$repo" && python3 -I kernel/test_check_backend.py ) \
    >"$logs/$1_test_check_backend.out" 2>&1; echo "test_check_backend rc=$?" >>"$logs/$1_rc.txt"
}
{ echo "commit $(git -C "$repo" rev-parse HEAD)"; cargo --version; rustc --version; python3 --version; } \
  >"$logs/environment.txt" 2>&1
( cd "$repo/kernel" && cargo build --locked --release ) >"$logs/red_build.out" 2>&1
echo "build rc=$? crates=$(count)" >"$logs/red_rc.txt"
phase red
( cd "$repo/kernel" && cargo fetch --locked ) >"$logs/green_fetch.out" 2>&1
echo "fetch rc=$? crates=$(count)" >"$logs/green_rc.txt"
phase green
