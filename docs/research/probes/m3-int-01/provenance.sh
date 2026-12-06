#!/usr/bin/env bash
# M3-INT-01/07 provenance of curve25519-dalek 5.1.0 against 5.0.0 (2026-12-06).
# Reads the two .crate files from the cargo registry cache, fetches the upstream commit named by
# 5.1.0's .cargo_vcs_info.json, and queries crates.io for both versions. Writes nothing in the
# repository except into <out dir>; the work directory holds the extracted sources.
# Usage: provenance.sh <empty work dir> <out dir>
set -euo pipefail
work=$(realpath "$1"); out=$(realpath "$2"); mkdir -p "$work" "$out"
cache=${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
UP=https://github.com/dalek-cryptography/curve25519-dalek
{
  echo "## crate files (cargo registry cache)"
  for v in 5.0.0 5.1.0; do
    f="$cache/curve25519-dalek-$v.crate"
    echo "$(sha256sum "$f" | cut -d' ' -f1)  $(stat -c %s "$f") bytes  curve25519-dalek-$v.crate"
    mkdir -p "$work/$v"; tar -xzf "$f" -C "$work/$v"
  done
  echo; echo "## kernel/Cargo.lock checksum entries (canonical tree, 5.0.0)"
  grep -A3 '^name = "curve25519-dalek"$' "$repo/kernel/Cargo.lock" | grep -E 'version|checksum'
  echo; echo "## crates.io API (created_at, checksum, yanked)"
  for v in 5.0.0 5.1.0; do
    curl -sf --max-time 60 -H "User-Agent: woven-provenance-check" \
      "https://crates.io/api/v1/crates/curve25519-dalek/$v" |
      python3 -I -c "import json,sys;d=json.load(sys.stdin)['version'];print(d['num'],d['created_at'],d['checksum'],'yanked' if d['yanked'] else 'not-yanked')"
  done
  echo; echo "## .cargo_vcs_info.json"
  for v in 5.0.0 5.1.0; do echo "-- $v"; cat "$work/$v/curve25519-dalek-$v/.cargo_vcs_info.json"; echo; done
  sha1=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1]))['git']['sha1'])" "$work/5.1.0/curve25519-dalek-5.1.0/.cargo_vcs_info.json")
  echo; echo "## upstream commit $sha1"
  git init -q "$work/up"
  git -C "$work/up" fetch -q --depth 1 "$UP" "$sha1"
  git -C "$work/up" log -1 --format='%H %cd %s' --date=iso-strict FETCH_HEAD
  mkdir -p "$work/up-tree"; git -C "$work/up" archive FETCH_HEAD curve25519-dalek | tar -x -C "$work/up-tree"
  echo; echo "## upstream tree curve25519-dalek/ vs the published 5.1.0 crate (diff -r, summary)"
  ( cd "$work" && diff -rq up-tree/curve25519-dalek 5.1.0/curve25519-dalek-5.1.0 || true )
  cmp "$work/up-tree/curve25519-dalek/Cargo.toml" "$work/5.1.0/curve25519-dalek-5.1.0/Cargo.toml.orig" &&
    echo "Cargo.toml.orig is byte-identical to upstream Cargo.toml"
  grep -A4 '^exclude' "$work/5.1.0/curve25519-dalek-5.1.0/Cargo.toml"
  echo; echo "## ancestry: is $sha1 on upstream main?"
  git -C "$work/up" fetch -q --depth 200 "$UP" main
  echo "main = $(git -C "$work/up" rev-parse FETCH_HEAD)"
  if git -C "$work/up" merge-base --is-ancestor "$sha1" FETCH_HEAD; then echo "yes: ancestor of upstream main"; else echo "NOT within 200 commits of main"; fi
  echo; echo "## upstream tags naming 5.1 (ls-remote)"
  git ls-remote --tags "$UP" | grep -E '5\.1' || echo "none"
} > "$out/provenance.out" 2>&1
( cd "$work" && diff -ruN 5.0.0/curve25519-dalek-5.0.0 5.1.0/curve25519-dalek-5.1.0 > "$out/dalek-5.0.0-to-5.1.0.diff" || [ $? -eq 1 ] )
( cd "$out" && sha256sum dalek-5.0.0-to-5.1.0.diff ) >> "$out/provenance.out"
