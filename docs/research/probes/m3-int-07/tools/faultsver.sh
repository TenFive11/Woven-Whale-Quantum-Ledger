#!/usr/bin/env bash
# Which curve25519-dalek the strict-fault copies compiled, and with which backend.
W=$1
echo "## Cargo.lock of the unpatched copy"; grep -A1 '^name = "curve25519-dalek"$' "$W/unpatched/kernel/Cargo.lock"
echo "## curve25519-dalek sources named in the shared target's dep-info files"
for f in "$W"/target/release/deps/curve25519_dalek-*.d; do echo "$(basename "$f"): $(head -1 "$f" | grep -o 'curve25519-dalek-[0-9.]*/' | sort -u | tr '\n' ' ')"; done
echo "## build-script outputs"
for f in "$W"/target/release/build/curve25519-dalek-*/output; do echo "$(basename "$(dirname "$f")"): $(cat "$f" | tr '\n' ' ')"; done
