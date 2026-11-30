#!/usr/bin/env bash
# Prove that woven-witness builds from vendored sources alone: --locked --offline, with an empty
# CARGO_HOME whose only source is the vendor directory, on a temporary copy of kernel/.
#
# Usage: kernel/check_offline_build.sh
# Exit 0 when the release build succeeds and the built binary answers --build-info, whose
# output is printed last. The repository tree is never written to.
set -euo pipefail

kernel="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "== vendoring the locked sources into a temp dir"
if ! (cd "$kernel" && cargo vendor --locked --versioned-dirs "$work/vendor" >/dev/null 2>"$work/vendor.log"); then
  cat "$work/vendor.log" >&2
  exit 1
fi
echo "vendored $(find "$work/vendor" -mindepth 1 -maxdepth 1 -type d | wc -l) crates"

echo "== temp CARGO_HOME with source replacement"
mkdir -p "$work/cargo-home"
cat >"$work/cargo-home/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$work/vendor"

[net]
offline = true
EOF

echo "== temp copy of kernel/ (without target/)"
mkdir -p "$work/kernel"
tar -C "$kernel" --exclude=./target --exclude='__pycache__' -cf - . | tar -C "$work/kernel" -xf -

echo "== cargo build --locked --offline --release -p woven-witness"
(
  cd "$work/kernel"
  CARGO_HOME="$work/cargo-home" CARGO_NET_OFFLINE=true \
    cargo build --locked --offline --release -p woven-witness
)

bin="$work/kernel/target/release/woven-witness"
echo "== built $(sha256sum "$bin" | cut -d' ' -f1)  woven-witness"
"$bin" --build-info
