#!/usr/bin/env bash
# Run each failing-first check as verify.sh runs it: a clone at the pre-change commit with the
# a616149 test file copied in. usage: run.sh <repository>; writes <check>.<commit>.out here.
set -u
REPO="$(cd "${1:?usage: run.sh <repository>}" && pwd)"
OUT="$(cd "$(dirname "$0")" && pwd)"; WORK="$(mktemp -d)"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$WORK/gitconfig"
one() { local name="$1" c="$2" f="$3"; shift 3; local d="$WORK/$name.$c/repo"
  git clone -q "$REPO" "$d" && git -C "$d" checkout -q --detach "$c" && mkdir -p "$d/$(dirname "$f")" &&
  git -C "$REPO" show "a616149:$f" > "$d/$f"
  ( cd "$d" && "$@" "$d/$f" ) > "$OUT/$name.$c.out" 2>&1; echo "rc=$?" >> "$OUT/$name.$c.out"
  pkill -f -- "$WORK/.*run_p5_multiheight_testnet\.py" >/dev/null 2>&1 || true; }
one registration e7e881d verification/test_p5_registration.py python3 -I
one exact_target ebc0016 verification/test_p5_exact_target.py python3 -I
one harness_map 913f8ec scripts/test/harness-map.test.mjs node --test --test-reporter=tap
one witness_anchor 5c3fb93 verification/test_p5_witness_anchor.py python3 -I
one round_deadline 75d3d40 verification/test_p5_round_deadline.py python3 -I
one round_deadline 9a4fed9 verification/test_p5_round_deadline.py python3 -I
rm -rf "$WORK"; echo done
