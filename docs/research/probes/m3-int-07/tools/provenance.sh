#!/usr/bin/env bash
# Provenance of curve25519-dalek 5.1.0 for M3-INT-07: index checksum, fresh .crate download, lock
# checksum and the cargo cache copy. Nothing downloaded is executed or unpacked.
set -u
LOCK=$1
DL=$(mktemp -d /tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/m3int07/dl.XXXXXX)
echo "## crates.io sparse index (https://index.crates.io/cu/rv/curve25519-dalek), fetched $(date -u +%Y-%m-%dT%H:%M:%SZ)"
curl -sS --fail https://index.crates.io/cu/rv/curve25519-dalek -o "$DL/index.jsonl" || { echo "index fetch failed"; exit 1; }
python3 -I -c '
import json,sys
for line in open(sys.argv[1]):
    d=json.loads(line)
    if d["vers"] in ("5.0.0","5.1.0"):
        print("index", d["vers"], "cksum", d["cksum"], "yanked", d["yanked"], "rust_version", d.get("rust_version"))
' "$DL/index.jsonl"
echo "## crates.io sparse index (https://index.crates.io/ed/25/ed25519-dalek), newest entries"
curl -sS --fail https://index.crates.io/ed/25/ed25519-dalek -o "$DL/ed.jsonl" && python3 -I -c '
import json,sys
for line in list(open(sys.argv[1]))[-4:]:
    d=json.loads(line)
    print("index ed25519-dalek", d["vers"], "yanked", d["yanked"], "curve25519-dalek req", [x["req"] for x in d["deps"] if x["name"]=="curve25519-dalek"])
' "$DL/ed.jsonl"
echo "## download https://static.crates.io/crates/curve25519-dalek/curve25519-dalek-5.1.0.crate (new scratch dir)"
curl -sS --fail -L https://static.crates.io/crates/curve25519-dalek/curve25519-dalek-5.1.0.crate -o "$DL/c.crate" || { echo "download failed"; exit 1; }
echo "sha256 $(sha256sum < "$DL/c.crate" | cut -c1-64)  size $(stat -c %s "$DL/c.crate")"
echo "## updated Cargo.lock entry"
grep -A3 '^name = "curve25519-dalek"$' "$LOCK"
echo "## cargo registry cache copy"
for f in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/curve25519-dalek-5.1.0.crate; do
  echo "$(sha256sum < "$f" | cut -c1-64)  $(stat -c '%s %y' "$f")  ${f#$HOME/}"
done
want=94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f
idx=$(python3 -I -c 'import json,sys;print([json.loads(l)["cksum"] for l in open(sys.argv[1]) if json.loads(l)["vers"]=="5.1.0"][0])' "$DL/index.jsonl")
got=$(sha256sum < "$DL/c.crate" | cut -c1-64)
lck=$(grep -A3 '^name = "curve25519-dalek"$' "$LOCK" | sed -n 's/^checksum = "\(.*\)"/\1/p')
echo "## comparison"
echo "index=$idx"; echo "crate=$got"; echo "lock =$lck"; echo "expected (SEC-EX provenance.out)=$want"
[ "$idx" = "$got" ] && [ "$got" = "$lck" ] && [ "$lck" = "$want" ] && echo "MATCH: index, download, lock and the SEC-EX record agree" || { echo "MISMATCH"; exit 1; }
rm -rf "$DL"
