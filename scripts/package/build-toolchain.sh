#!/usr/bin/env bash
# Build the offline Rust toolchain companion archive from an installed rustup toolchain.
#   usage: build-toolchain.sh <toolchain dir> <out dir> [<version>]
#   e.g.   build-toolchain.sh ~/.rustup/toolchains/1.97.0-x86_64-unknown-linux-gnu dist/ 1.97.0
# The archive is separate from the source package and separately checksummed. Writes to <out dir>:
#   rust-toolchain-<dir name>.tar.xz             the toolchain, deterministic (see lib.sh dtar),
#                                                with <dir name>/ at its top
#   rust-toolchain-<dir name>.tar.xz.sha256      SHA-256 of the archive and of the two files below
#   rust-toolchain-<dir name>.multirust-channel-manifest.toml
#                                                provenance: rustup's copy of the official channel
#                                                manifest (lib/rustlib/), naming the release, its
#                                                date and the hash of every component download
#   rust-toolchain-<dir name>.components         the components installed (lib/rustlib/components)
# Every mtime in the archive is the manifest's release date, so a rebuild gives the same bytes.
set -euo pipefail
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

[ $# -ge 2 ] || die "usage: build-toolchain.sh <toolchain dir> <out dir> [<version>]"
SRC="$(cd "$1" && pwd)" || die "no such directory: $1"
OUT="$2"; VERSION="${3:-1.97.0}"
NAME="$(basename "$SRC")"
RUSTLIB="$SRC/lib/rustlib"
MANIFEST="$RUSTLIB/multirust-channel-manifest.toml"

[ -f "$MANIFEST" ] || die "$NAME has no lib/rustlib/multirust-channel-manifest.toml: not a rustup toolchain"
[ -f "$RUSTLIB/components" ] || die "$NAME has no lib/rustlib/components"
for tool in cargo rustc; do [ -x "$SRC/bin/$tool" ] || die "$NAME has no bin/$tool"; done
got="$("$SRC/bin/cargo" --version)"
case "$got" in "cargo $VERSION "*) ;; *) die "bin/cargo reports '$got', not cargo $VERSION" ;; esac
got="$("$SRC/bin/rustc" --version)"
case "$got" in "rustc $VERSION "*) ;; *) die "bin/rustc reports '$got', not rustc $VERSION" ;; esac

date="$(sed -n 's/^date = "\([0-9-]*\)"$/\1/p' "$MANIFEST" | head -1)"
[ -n "$date" ] || die "no date in $MANIFEST"
epoch="$(date -u -d "$date" +%s)"

mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
base="rust-toolchain-$NAME"
dtar "$(dirname "$SRC")" "$NAME" "$OUT/$base.tar.xz.part" "$epoch"
mv "$OUT/$base.tar.xz.part" "$OUT/$base.tar.xz"
cp "$MANIFEST" "$OUT/$base.multirust-channel-manifest.toml"
cp "$RUSTLIB/components" "$OUT/$base.components"
( cd "$OUT" && sha256sum "$base.tar.xz" "$base.multirust-channel-manifest.toml" "$base.components" > "$base.tar.xz.sha256" )
echo "built $OUT/$base.tar.xz ($(du -h "$OUT/$base.tar.xz" | cut -f1)), channel manifest of $date"
cat "$OUT/$base.tar.xz.sha256"
