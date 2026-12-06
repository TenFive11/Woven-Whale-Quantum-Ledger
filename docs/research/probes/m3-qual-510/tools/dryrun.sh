#!/usr/bin/env bash
# Ruling 1 (2026-12-06) qualification dry run of curve25519-dalek =5.1.0 on a COPY of kernel/.
# The repository's kernel/Cargo.toml, Cargo.lock and expected_features.txt are never written;
# their sha256 is printed before and after so the run proves it.
#
# Usage: dryrun.sh <repo> <work dir, must not exist> <advisory-db checkout> <log dir>
# Each step writes <log dir>/<step>.out, with its command and exit status; rc.tsv lists them.
set -u
repo=$(realpath "$1"); work=$(realpath -m "$2"); db=$(realpath "$3"); logs=$(realpath -m "$4")
[ -e "$work" ] && { echo "work dir exists: $work" >&2; exit 2; }
mkdir -p "$work" "$logs"; : > "$logs/rc.tsv"
K="$work/kernel"; C="$work/canonical"

step() { # step <name> <command...>; runs in the current directory
  local name=$1; shift
  { echo "\$ $*"; echo "# cwd ${PWD/#$work/<work>}  utc $(date -u +%FT%TZ)"; } > "$logs/$name.out"
  "$@" >> "$logs/$name.out" 2>&1; local rc=$?
  echo "# exit $rc" >> "$logs/$name.out"; printf '%s\t%s\n' "$name" "$rc" >> "$logs/rc.tsv"
  return 0
}
tracked() { (cd "$repo" && sha256sum kernel/Cargo.toml kernel/Cargo.lock kernel/expected_features.txt); }

cd "$repo"
step tracked_before tracked
for d in "$K" "$C"; do
  mkdir -p "$d"; tar -C "$repo/kernel" --exclude=./target --exclude='__pycache__' -cf - . | tar -C "$d" -xf -
done

# 1. The pin: the one manifest line, then the precise lock update, offline.
cd "$K"
sed -i 's/^curve25519-dalek = { version = "=5.0.0", default-features = false }$/curve25519-dalek = { version = "=5.1.0", default-features = false }/' Cargo.toml
step manifest_diff diff -u "$repo/kernel/Cargo.toml" Cargo.toml
step cargo_update cargo update -p curve25519-dalek --precise 5.1.0 --offline
step lock_diff diff -u "$repo/kernel/Cargo.lock" Cargo.lock

# 2. The resolved feature graph of the whole workspace, both versions, every target kind.
feat() { cargo tree --locked --offline --workspace -e features,normal,build,dev --prefix none --target all \
  | sed -e 's/[[:space:]]*$//' -e "s#($1/#(<kernel>/#" | grep -v '^$' | sort -u; }
(cd "$C" && feat "$C") > "$work/features_500.txt"
(cd "$K" && feat "$K") > "$work/features_510.txt"
step features_workspace_diff diff "$work/features_500.txt" "$work/features_510.txt"
sed 's/^curve25519-dalek v5\.0\.0/curve25519-dalek v5.1.0/' "$work/features_500.txt" | sort -u > "$work/features_500_renamed.txt"
step features_workspace_renamed_diff diff "$work/features_500_renamed.txt" "$work/features_510.txt"
step features_workspace_counts wc -l "$work/features_500.txt" "$work/features_510.txt"
step metadata_dalek python3 -I "$repo/docs/research/probes/m3-qual-510/tools/metadata_summary.py" "$C" "$K"

# 3. Full workspace offline closure: vendor the 5.1.0 lock, then build, test and lint every
#    workspace member and target from the vendor directory alone, with an empty CARGO_HOME.
step vendor cargo vendor --locked --offline --versioned-dirs "$work/vendor"
step vendor_dalek_checksum python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["package"])' \
  "$work/vendor/curve25519-dalek-5.1.0/.cargo-checksum.json"
step vendor_count sh -c "find '$work/vendor' -mindepth 1 -maxdepth 1 -type d | sort | sed 's#.*/##'"
mkdir -p "$work/cargo-home"
cat > "$work/cargo-home/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$work/vendor"

[net]
offline = true
EOF
off() { CARGO_HOME="$work/cargo-home" CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$work/target-offline" "$@"; }
step offline_build_release off cargo build --locked --offline --release --workspace --all-targets
step offline_build_barriers off cargo build --locked --offline --release -p woven-witness --features crash-barriers
step offline_clippy off cargo clippy --locked --offline --workspace --all-targets -- -D warnings
step offline_test off cargo test --locked --offline --workspace --no-fail-fast
step offline_build_info "$work/target-offline/release/woven-witness" --build-info

# 4. The backend: the copy's own check (its .cargo/config.toml selects serial), on the copy.
step check_backend python3 -I "$K/check_backend.py" --from-dir "$K" --scan-outputs "$work/target-offline" -- --release

# 5. Advisories on the given db: the 5.1.0 lock and, as a control, the canonical lock.
step db_commit git -C "$db" log -1 --format='%H %cI'
step advisories_510 python3 -I "$K/check_advisories.py" "$K/Cargo.lock" "$db"
step advisories_500_control python3 -I "$K/check_advisories.py" "$repo/kernel/Cargo.lock" "$db"

# 6. The 14-day age gate on the 5.1.0 lock (needs crates.io). Expected to refuse before
#    2026-12-13T06:38Z.
step lock_age_510 python3 -I "$K/check_lock_age.py" "$K/Cargo.lock"

cd "$repo"
step tracked_after tracked
cmp -s <(sed 1,2d "$logs/tracked_before.out") <(sed 1,2d "$logs/tracked_after.out") \
  && echo "tracked kernel files unchanged" >> "$logs/rc.tsv" || echo "TRACKED KERNEL FILES CHANGED" >> "$logs/rc.tsv"
