#!/usr/bin/env bash
# Run the kernel workspace tests on the 5.1.0 manifest and lock from dryrun.sh, inside a detached
# worktree of the whole repository (the tests read ../verification and the runner, and the store
# tests drop privileges, so the tree must be world-traversable). The main checkout is not written.
#
# Usage: worktree_tests.sh <repo> <worktree path, must not exist> <dryrun work dir> <log dir>
# Two runs, each `cargo test --locked --workspace --no-fail-fast`:
#   test_registry: the normal cargo home;
#   test_vendored: an empty cargo home whose only source is the dry run's vendor directory, offline.
# The worktree is removed at the end.
set -u
repo=$(realpath "$1"); wt=$(realpath -m "$2"); work=$(realpath "$3"); logs=$(realpath -m "$4")
[ -e "$wt" ] && { echo "worktree path exists: $wt" >&2; exit 2; }
mkdir -p "$logs"; : > "$logs/worktree_rc.tsv"

step() {
  local name=$1; shift
  { echo "\$ $*"; echo "# cwd ${PWD/#$wt/<wt>}  utc $(date -u +%FT%TZ)"; } > "$logs/$name.out"
  "$@" >> "$logs/$name.out" 2>&1; local rc=$?
  echo "# exit $rc" >> "$logs/$name.out"; printf '%s\t%s\n' "$name" "$rc" >> "$logs/worktree_rc.tsv"
}

cd "$repo"
step worktree_add git worktree add --detach "$wt" HEAD
step worktree_head git -C "$wt" rev-parse HEAD
cp "$work/kernel/Cargo.toml" "$work/kernel/Cargo.lock" "$wt/kernel/"
step worktree_kernel_diff git -C "$wt" diff --stat -- kernel

cd "$wt/kernel"
step test_registry cargo test --locked --workspace --no-fail-fast
mkdir -p "$wt/.vendored-home"
cat > "$wt/.vendored-home/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$work/vendor"

[net]
offline = true
EOF
step test_vendored env CARGO_HOME="$wt/.vendored-home" CARGO_TARGET_DIR="$wt/target-vendored" \
  cargo test --locked --offline --workspace --no-fail-fast

cd "$repo"
step worktree_remove git worktree remove --force "$wt"
step main_kernel_clean git diff --stat -- kernel
