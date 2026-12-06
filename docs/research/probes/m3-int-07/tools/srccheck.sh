#!/usr/bin/env bash
# Compare cargo's unpacked registry sources of a crate with a fresh tar extraction of the
# verified .crate (downloaded again into a new scratch dir). Nothing is executed from either.
set -u
name=$1; ver=$2; want=$3
DL=$(mktemp -d /tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/m3int07/src.XXXXXX)
curl -sS --fail -L "https://static.crates.io/crates/$name/$name-$ver.crate" -o "$DL/c.crate" || exit 1
got=$(sha256sum < "$DL/c.crate" | cut -c1-64); echo "download sha256 $got"
[ "$got" = "$want" ] || { echo "MISMATCH with $want"; exit 1; }
mkdir "$DL/x"; tar -xzf "$DL/c.crate" -C "$DL/x"
for d in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$name-$ver"; do
  echo "unpacked: ${d#$HOME/} ($(find "$d" -type f | wc -l) files; .cargo-ok: $(cat "$d/.cargo-ok" 2>/dev/null))"
  diff -r -x .cargo-ok "$DL/x/$name-$ver" "$d" && echo "IDENTICAL to the fresh extraction ($(find "$DL/x/$name-$ver" -type f | wc -l) files)" || { echo DIFFERENT; rm -rf "$DL"; exit 1; }
done
rm -rf "$DL"
