#!/usr/bin/env bash
# Independent verification kit (V-KIT): one entry point that reruns the M1, M2 and M2.1
# verification and the phase 3 checks on one committed tree, compares each step's output with the
# expected result lines in scripts/verify-kit/expected.json (quoted from committed evidence), and
# writes every log, a summary table and checksums to an output directory.
#
# The kit reproduces Measured results on the operator's machine. It proves nothing, and it never
# reports hosted CI: CI status is whatever a hosted run shows (scripts/verify-kit/README.md).
#
#   usage: scripts/verify-kit/run-kit.sh [--quick] [--allow-dirty] [--out DIR] [--repo DIR]
#          scripts/verify-kit/run-kit.sh --list [--quick]
#
#   --quick        skip the long runners (the steps whose mode is "full" in expected.json: the
#                  M2.1 planted faults, the A-IF full suite, the M1 extended run, the S1 controls);
#                  each one is reported as SKIPPED (--quick), never as PASS
#   --allow-dirty  run on a tree whose `git status --porcelain` is not empty (not a reproduction)
#   --out DIR      output directory, outside the repository (default: a new directory in $TMPDIR)
#   --repo DIR     the checkout to verify (default: the repository holding this script)
#   --only IDS     run only these steps (comma-separated ids), e.g. to rerun one that failed; the
#                  others are SKIPPED (not in --only), so such a run is never a reproduction
#   --list         print the steps, in order, with their mode and needs, and exit
#
# Exit status: 0 every step PASS (full mode, nothing skipped); 1 a step FAILED or a checksum
# differs; 2 no failure, but a step was SKIPPED (quick mode, not root, no ptrace, no network, no
# Java): an incomplete run; 3 refused before any step ran (dirty tree, bad arguments, a missing
# tool, expected.json and this script disagree).
#
# Rules kept from the repository: Python runs as `nice -n 19 "$py" -I` from a fresh temp dir,
# never with -O (the checks are asserts); cargo runs with --locked from kernel/; every step's
# output goes to its own log, never through $(...); the pinned runner and the frozen M1 files are
# only read.
set -uo pipefail
umask 022

die() { echo "run-kit: $*" >&2; exit 3; }

QUICK=0 ALLOW_DIRTY=0 LIST=0 OUT="" REPO="" ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --allow-dirty) ALLOW_DIRTY=1 ;;
    --list) LIST=1 ;;
    --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT="$2"; shift ;;
    --repo) [ $# -ge 2 ] || die "--repo needs a directory"; REPO="$2"; shift ;;
    --only) [ $# -ge 2 ] || die "--only needs step ids"; ONLY=",$2,"; shift ;;
    -h|--help) sed -n '2,28p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
[ -n "$REPO" ] || REPO="$(git -C "$HERE" rev-parse --show-toplevel 2>/dev/null)" || die "not inside a git checkout; pass --repo"
REPO="$(cd "$REPO" 2>/dev/null && pwd -P)" || die "no such directory: $REPO"
EXPECTED="$REPO/scripts/verify-kit/expected.json"
[ -f "$EXPECTED" ] || die "missing $EXPECTED"
command -v python3 >/dev/null || die "python3 is required"

# The steps, in order. Each id has an entry in expected.json (mode, needs, expected lines) and a
# case in run_cmd below. The kit refuses to start if the two lists differ.
STEPS=(
  kernel_build kernel_build_barriers kernel_clippy kernel_clippy_barriers
  kernel_test kernel_test_barriers
  check_backend check_backend_tests check_offline_build check_lock_age
  m1_frozen m1_parity m1_mutants_selftest m1_mutants m1_extended
  m2_history m2_acceptance m2_wire m2_crash m2_interop
  refinement_s_a availability_ctmc witness_faults_selftest witness_faults
  strict_corpus strict_legacy strict_rust strict_protocol strict_mixed strict_policy_context strict_certified strict_policy_node strict_key_registry strict_readiness strict_faults_selftest strict_faults
  o13_full o13_scenarios
  anchor_sim_round2 anchor_sim_fixwave anchor_sim_full
  s1_controls
  npm_check
)

# meta <id>: "mode needs(comma list or -) per_interpreter(yes|no) title" from expected.json.
META_TSV="$(python3 -I -c '
import json, sys
for s in json.load(open(sys.argv[1]))["steps"]:
    print("\t".join([s["id"], s["mode"], ",".join(s["needs"]) or "-", "yes" if s["per_interpreter"] else "no", s["title"]]))
' "$EXPECTED")" || die "cannot read $EXPECTED"
meta() { awk -F'\t' -v id="$1" -v f="$2" '$1 == id { print $f }' <<<"$META_TSV"; }

kit_ids="$(printf '%s\n' "${STEPS[@]}")"
json_ids="$(cut -f1 <<<"$META_TSV")"
[ "$kit_ids" = "$json_ids" ] || die "the steps of run-kit.sh and expected.json differ (same ids, same order required):
$(diff <(echo "$kit_ids") <(echo "$json_ids"))"

if [ -n "$ONLY" ]; then
  for id in $(tr ',' ' ' <<<"$ONLY"); do grep -qxF "$id" <<<"$kit_ids" || die "--only: no step $id (see --list)"; done
fi

if [ $LIST -eq 1 ]; then
  for id in "${STEPS[@]}"; do
    note=""
    [ $QUICK -eq 1 ] && [ "$(meta "$id" 2)" = full ] && note="  SKIPPED (--quick)"
    printf '%-24s mode=%-4s needs=%-10s per-interpreter=%-3s %s%s\n' "$id" "$(meta "$id" 2)" \
      "$(meta "$id" 3)" "$(meta "$id" 4)" "$(meta "$id" 5)" "$note"
  done
  exit 0
fi

# ---- 1. Commit and clean status, before anything else -----------------------------------------
git -C "$REPO" rev-parse --git-dir >/dev/null 2>&1 || die "$REPO is not a git checkout"
COMMIT="$(git -C "$REPO" rev-parse HEAD)" || die "no commit at $REPO"
PORCELAIN="$(git -C "$REPO" status --porcelain --untracked-files=all)"
if [ -n "$PORCELAIN" ]; then
  if [ $ALLOW_DIRTY -eq 0 ]; then
    {
      echo "run-kit: the tree at $REPO is dirty (git status --porcelain is not empty):"
      head -20 <<<"$PORCELAIN" | sed 's/^/  /'
      echo "run-kit: commit or stash first, or pass --allow-dirty (such a run is not a reproduction)."
    } >&2
    exit 3
  fi
  STATUS_LINE="NOT clean (--allow-dirty): $(wc -l <<<"$PORCELAIN") entries"
else
  STATUS_LINE="clean"
fi

# ---- 2. Output and work directories -----------------------------------------------------------
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
[ -n "$OUT" ] || OUT="${TMPDIR:-/tmp}/woven-vkit-${COMMIT:0:12}-$STAMP"
mkdir -p "$OUT" || die "cannot create $OUT"
OUT="$(cd "$OUT" && pwd -P)"
case "$OUT/" in "$REPO"/*) die "--out must be outside the repository (a log inside it dirties the tree): $OUT" ;; esac
[ -z "$(ls -A "$OUT")" ] || die "--out must be empty or new: $OUT"
mkdir -p "$OUT/logs" "$OUT/work"
# uid 65534 (the store tests' re-run) must be able to traverse the work dir and the checkout.
chmod 755 "$OUT" "$OUT/logs" "$OUT/work"
WORK="$OUT/work"
RESULTS="$OUT/manifest-result.tsv"
ROWS="$OUT/.rows.tsv"
: >"$ROWS"
printf 'step\tinterpreter\tkind\texpected\tfound\tlog:line\n' >"$RESULTS"

# The suites read these; pin them to the recorded defaults by clearing them.
unset WOVEN_M2_SEED WOVEN_M2_BURST_REPS WOVEN_P5_TIME_SCALE PTRACE_REFUSED PYTHONOPTIMIZE
export WOVEN_WITNESS_BIN="$REPO/kernel/target/release/woven-witness"
export WOVEN_WITNESS_BARRIER_BIN="$REPO/kernel/target/barriers/release/woven-witness"

# ---- 3. Preflight: machine, tools, interpreters, root, ptrace, network, checksums --------------
PRE="$OUT/preflight.out"
ver() { "$@" 2>&1 | head -1; }
{
  echo "# run-kit preflight"
  echo "# commit $COMMIT"
  echo "# git status --porcelain: $STATUS_LINE"
  echo "# started $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(nproc) CPUs, $(uname -r), uid $(id -u), load $(cut -d' ' -f1-3 /proc/loadavg)"
  echo "# mode: $([ $QUICK -eq 1 ] && echo quick || echo full)"
  echo "uname: $(uname -a)"
  [ -r /etc/os-release ] && echo "os: $(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
  echo "memory: $(awk '/MemTotal/ {print $2" kB"}' /proc/meminfo)"
  echo "filesystem of the checkout: $(stat -f -c %T "$REPO")"
  for t in cargo rustc cc node npm java strace setpriv openssl git; do
    if command -v "$t" >/dev/null; then
      case "$t" in
        cargo|rustc) echo "$t: $(cd "$REPO/kernel" && ver "$t" --version)" ;;
        java) echo "java: $(java -version 2>&1 | grep -v "^Picked up" | head -1)" ;;
        strace) echo "strace: $(ver strace -V)" ;;
        openssl) echo "openssl: $(ver openssl version)" ;;
        *) echo "$t: $(ver "$t" --version)" ;;
      esac
    else
      echo "$t: MISSING"
    fi
  done
  echo "rust-toolchain.toml: $(tr '\n' ' ' <"$REPO/kernel/rust-toolchain.toml")"
  echo "suite variables cleared: WOVEN_M2_SEED WOVEN_M2_BURST_REPS WOVEN_P5_TIME_SCALE"
} >"$PRE"

for t in cargo git nice timeout sha256sum; do
  command -v "$t" >/dev/null || die "missing tool: $t"
done
(cd "$REPO/kernel" && cargo --version) | grep -q '^cargo 1\.97\.0 ' || die "cargo in kernel/ is not 1.97.0 (kernel/rust-toolchain.toml); see $PRE"

# Interpreters: each distinct CPython on PATH, marked RECORDED when its OpenSSL string and its
# "Python x / SQLite y" key are both reference environments (reference_outcomes.json). M2 suites
# run only under RECORDED interpreters: the kit never re-records an outcome.
INTERPS=()
declare -A IVER ISSL
seen=""
for cand in python3 python3.13 python3.12 python3.11; do
  p="$(command -v "$cand" 2>/dev/null)" || continue
  info="$("$p" -I -c 'import sys, ssl, sqlite3; print(sys.version.split()[0]); print(ssl.OPENSSL_VERSION); print(sqlite3.sqlite_version); print(sys.version)' 2>/dev/null)" || continue
  v="$(sed -n 1p <<<"$info")"; s="$(sed -n 2p <<<"$info")"; q="$(sed -n 3p <<<"$info")"; full="$(sed -n 4p <<<"$info")"
  grep -qxF "$full" <<<"$seen" && continue
  seen+="$full"$'\n'
  rec="$(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))["reference_environments"]
print("RECORDED" if sys.argv[2] in d["openssl"] and sys.argv[3] in d["storage"] else "UNRECORDED")
' "$EXPECTED" "$s" "Python $v / SQLite $q")"
  echo "interpreter $p: Python $v / $s / SQLite $q: $rec" >>"$PRE"
  if [ "$rec" = RECORDED ]; then INTERPS+=("$p"); IVER[$p]="$v"; ISSL[$p]="$s"; fi
done
PYMAIN="${INTERPS[0]:-$(command -v python3)}"
[ -n "${IVER[$PYMAIN]:-}" ] || { IVER[$PYMAIN]="$("$PYMAIN" -I -c 'import sys; print(sys.version.split()[0])')"; ISSL[$PYMAIN]="$("$PYMAIN" -I -c 'import ssl; print(ssl.OPENSSL_VERSION)')"; }
echo "interpreters for the per-interpreter steps: ${INTERPS[*]:-none}" >>"$PRE"
echo "interpreter for the other Python steps: $PYMAIN" >>"$PRE"

IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
echo "root: $([ $IS_ROOT -eq 1 ] && echo yes || echo "no (uid $(id -u))")" >>"$PRE"

# ptrace: the crash cuts and interop cases attach `strace -p` to a running witness. An attach that
# is still tracing when timeout stops it (exit 124) works.
PTRACE_OK=0 PTRACE_WHY="strace is missing"
if command -v strace >/dev/null; then
  sleep 30 & sp=$!
  timeout 2 strace -o /dev/null -p "$sp" >"$WORK/ptrace-probe.txt" 2>&1; prc=$?
  kill "$sp" 2>/dev/null; wait "$sp" 2>/dev/null
  if [ $prc -eq 124 ]; then PTRACE_OK=1; PTRACE_WHY=""; else PTRACE_WHY="strace -p refused (exit $prc: $(head -1 "$WORK/ptrace-probe.txt"))"; fi
fi
echo "ptrace attach: $([ $PTRACE_OK -eq 1 ] && echo works || echo "$PTRACE_WHY")" >>"$PRE"
[ -r /proc/sys/kernel/yama/ptrace_scope ] && echo "yama ptrace_scope: $(cat /proc/sys/kernel/yama/ptrace_scope)" >>"$PRE"

# network: crates.io answers (check_lock_age.py) and the npm registry answers (npm ci).
NET_OK=0 NET_WHY="crates.io did not answer"
if "$PYMAIN" -I -c 'import urllib.request; urllib.request.urlopen("https://crates.io/api/v1/crates/serde", timeout=15).read(64)' >"$WORK/net-probe.txt" 2>&1; then
  NET_OK=1; NET_WHY=""
else
  NET_WHY="crates.io did not answer ($(tail -1 "$WORK/net-probe.txt"))"
fi
echo "network: $([ $NET_OK -eq 1 ] && echo "crates.io answers" || echo "$NET_WHY")" >>"$PRE"

if [ $IS_ROOT -eq 1 ]; then
  # As root, three store tests re-run their binary as uid 65534, which must traverse the checkout.
  if setpriv --reuid=65534 --regid=65534 --clear-groups test -x "$REPO/kernel" 2>/dev/null; then
    echo "uid 65534 traverses $REPO/kernel: yes" >>"$PRE"
  else
    echo "uid 65534 traverses $REPO/kernel: NO (a 0700 directory above it; the root branch of three store tests fails)" >>"$PRE"
  fi
  # Each step's TMPDIR is under $WORK, and the same store tests create their directories there as
  # uid 65534. A 0700 directory above --out makes them fail with EACCES, which looks like a store
  # defect; stop here instead (observed 2026-12-05 with --out under a 0700 scratch directory).
  if setpriv --reuid=65534 --regid=65534 --clear-groups test -x "$WORK" 2>/dev/null; then
    echo "uid 65534 traverses $WORK: yes" >>"$PRE"
  else
    die "uid 65534 cannot traverse $WORK (a 0700 directory above --out); choose --out under a world-traversable directory such as /tmp"
  fi
fi

# Checksums: the pinned runner and the frozen M1 files against expected.json.
CHK="$OUT/checksums.out"
python3 -I -c '
import hashlib, json, sys
from pathlib import Path
repo, e = Path(sys.argv[1]), json.load(open(sys.argv[2]))
want = {e["pinned_runner"]["path"]: e["pinned_runner"]["sha256"], **e["frozen_files"]["sha256"]}
bad = 0
for rel, h in want.items():
    p = repo / rel
    got = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "MISSING"
    verdict = "ok" if got == h else "DIFFERS from " + h
    print(got + "  " + rel + "  " + verdict)
    bad += got != h
print(f"checksums: {len(want) - bad} of {len(want)} files match expected.json")
sys.exit(1 if bad else 0)
' "$REPO" "$EXPECTED" >"$CHK" 2>&1
CHK_RC=$?
tail -1 "$CHK" >>"$PRE"
cat "$PRE"
echo

# ---- 4. Steps ---------------------------------------------------------------------------------
# py <interpreter> <script> [args...]: from a fresh temp dir, isolated, never optimised.
py() { local py="$1"; shift; (cd "$(mktemp -d -p "$WORK")" && nice -n 19 "$py" -I -W error::ResourceWarning "$@"); }
cargo_k() { (cd "$REPO/kernel" && nice -n 19 cargo "$@"); }

run_cmd() {   # run_cmd <id> <interpreter>: the step's commands; output to stdout and stderr
  local id="$1" p="$2" V="$REPO/verification" K="$REPO/kernel"
  case "$id" in
    kernel_build)
      cargo_k build --locked --release || return
      (cd "$K" && sha256sum target/release/woven-witness target/release/woven-diff Cargo.lock && ./target/release/woven-witness --build-info) ;;
    kernel_build_barriers)
      cargo_k build --locked --release -p woven-witness --features crash-barriers --target-dir target/barriers || return
      (cd "$K" && sha256sum target/barriers/release/woven-witness) ;;
    kernel_clippy) cargo_k clippy --locked --all-targets -- -D warnings ;;
    kernel_clippy_barriers)
      cargo_k clippy --locked -p woven-witness --features crash-barriers --all-targets --target-dir target/barriers -- -D warnings ;;
    kernel_test) cargo_k test --locked ;;
    kernel_test_barriers) cargo_k test --locked -p woven-witness --features crash-barriers --target-dir target/barriers ;;
    check_backend)
      echo "## build started in kernel/"
      py "$p" "$K/check_backend.py" --from-dir "$K" -- --release || return
      echo "## build started at the repository root"
      py "$p" "$K/check_backend.py" --from-dir "$REPO" -- --release ;;
    check_backend_tests) py "$p" "$K/test_check_backend.py" -v ;;
    check_offline_build) (cd "$REPO" && nice -n 19 kernel/check_offline_build.sh) ;;
    check_lock_age) (sha256sum "$K/Cargo.lock" && py "$p" "$K/check_lock_age.py" "$K/Cargo.lock") ;;
    m1_frozen) py "$p" "$V/test_witness_m2_frozen.py" -v ;;
    m1_parity)
      WOVEN_ED25519_BACKEND=openssl KERNEL_DIFF_BIN="$K/target/release/woven-diff" py "$p" "$V/test_kernel_parity.py" ;;
    m1_mutants_selftest) py "$p" "$K/mutants/test_run_mutants.py" ;;
    m1_mutants) py "$p" "$K/mutants/run_mutants.py" "$REPO" "$(mktemp -d -p "$WORK")" ;;
    m1_extended)
      KERNEL_DIFF_BIN="$K/target/release/woven-diff" py "$p" "$V/kernel_parity/run_extended.py" --steps 200000 --seed 1990529179 ;;
    m2_history) py "$p" "$V/witness_m2/test_history.py" -v ;;
    m2_acceptance) py "$p" "$V/test_witness_m2.py" -v ;;
    m2_wire) py "$p" "$V/test_witness_m2_wire.py" -v ;;
    m2_crash) py "$p" "$V/test_witness_m2_crash.py" -v ;;
    m2_interop) py "$p" "$V/test_witness_m2_interop.py" -v ;;
    refinement_s_a) py "$p" "$V/refinement/test_s_a.py" -v ;;
    availability_ctmc) py "$p" "$V/test_availability_ctmc.py" ;;
    witness_faults_selftest) py "$p" "$K/mutants/test_run_witness_faults.py" ;;
    witness_faults) py "$p" "$K/mutants/run_witness_faults.py" "$REPO" "$WORK/faults" ;;
    strict_corpus) py "$p" "$V/test_ed25519_strict_corpus.py" ;;
    strict_legacy) py "$p" "$V/test_ed25519_strict_legacy.py" ;;
    strict_rust) py "$p" "$V/test_ed25519_strict_rust.py" -v ;;
    strict_protocol) py "$p" "$V/test_ed25519_strict_protocol.py" ;;
    strict_mixed) py "$p" "$V/test_ed25519_strict_mixed.py" ;;
    strict_policy_context) py "$p" "$V/test_ed25519_strict_policy_context.py" ;;
    strict_certified) py "$p" "$V/test_ed25519_strict_certified.py" ;;
    strict_policy_node) py "$p" "$V/test_ed25519_strict_policy_node.py" ;;
    strict_key_registry) py "$p" "$V/test_ed25519_strict_key_registry.py" ;;
    strict_readiness) py "$p" "$V/test_ed25519_strict_readiness.py" ;;
    strict_faults_selftest) py "$p" "$K/mutants/test_run_strict_faults.py" ;;
    strict_faults) py "$p" "$K/mutants/run_strict_faults.py" "$REPO" "$(mktemp -d -p "$WORK")" ;;
    o13_full) py "$p" "$V/test_availability_full.py" ;;
    o13_scenarios) py "$p" "$V/test_availability_full_scenarios.py" ;;
    anchor_sim_round2) py "$p" "$V/test_anchor_sim_round2.py" ;;
    anchor_sim_fixwave) py "$p" "$V/test_anchor_sim_fixwave.py" ;;
    anchor_sim_full) py "$p" "$V/test_anchor_sim.py" ;;
    s1_controls) (cd "$REPO" && java -version 2>&1 | head -1 && nice -n 19 formal/tlc/run_s1_controls.sh "$OUT/s1-logs") ;;
    npm_check) (cd "$REPO" && npm ci --no-audit --no-fund && npm run check) ;;
    *) echo "run-kit: no command for step $id" >&2; return 2 ;;
  esac
}

# Per-step time limit (seconds): generous multiples of the recorded wall times.
limit() {
  case "$1" in
    witness_faults) echo 10800 ;;
    anchor_sim_full|m1_extended|s1_controls) echo 5400 ;;
    m2_*|kernel_*|check_offline_build|npm_check|refinement_s_a|o13_*) echo 2700 ;;
    *) echo 1800 ;;
  esac
}

# check <id> <log> <rc> <openssl> <interp-label>: every expected line, one row each in $RESULTS.
check() {
  python3 -I -c '
import json, re, sys
exp, sid, log, rc, ssl, label, out = sys.argv[1:8]
steps = {s["id"]: s for s in json.load(open(exp))["steps"]}
lines = open(log, errors="replace").read().split("\n")
body = [(i + 1, l) for i, l in enumerate(lines)]
# Skip the kit header (leading "# " lines) and footer ("# exit status" line).
k = 0
while k < len(body) and body[k][1].startswith("# "):
    k += 1
body = [b for b in body[k:] if not b[1].startswith("# exit status ")]
missing = 0
rows = []
for it in steps[sid]["expect"]:
    if "openssl" in it and it["openssl"] != ssl:
        continue
    hit = None
    if "line" in it:
        kind, text = "line", it["line"]
        hit = next((n for n, l in body if l.rstrip() == text), None)
    elif "re" in it:
        kind, text = "re", it["re"]
        hit = next((n for n, l in body if re.search(text, l)), None)
    elif "absent_re" in it:
        kind, text = "absent", it["absent_re"]
        bad = next((n for n, l in body if re.search(text, l)), None)
        hit = "-" if bad is None else None
    elif "exit" in it:
        kind, text = "exit", str(it["exit"])
        hit = "-" if rc == text else None
    else:
        kind = "ordered"
        o = it["ordered_lines"]
        want = open(sys.argv[8] + "/" + o["path"]).read().split("\n")[o["from"] - 1:o["to"]]
        text = "%s lines %d-%d in order" % (o["path"], o["from"], o["to"])
        pos, n = 0, None
        for w in want:
            n = next((m for m, l in body if m > pos and l == w), None)
            if n is None:
                break
            pos = n
        hit = n
    found = hit is not None
    missing += not found
    rows.append("\t".join([sid, label, kind, text, "yes" if found else "no", f"{log.rsplit(chr(47), 1)[-1]}:{hit}" if found else "-"]))
with open(out, "a") as f:
    f.write("".join(r + "\n" for r in rows))
first = next((r.split("\t")[3] for r in rows if r.split("\t")[2] in ("line", "re", "ordered")), rows[0].split("\t")[3] if rows else "")
print(first[:44] + (f" (+{len(rows) - 1})" if len(rows) > 1 else ""))
print("yes" if missing == 0 else f"no ({missing} missing)")
' "$EXPECTED" "$1" "$2" "$3" "$4" "$5" "$RESULTS" "$REPO"
}

declare -i N_PASS=0 N_FAIL=0 N_SKIP=0
row() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >>"$ROWS"; }

skip_reason() {   # why a step cannot run here, or nothing
  local id="$1" needs
  needs="$(meta "$id" 3)"
  [ $QUICK -eq 1 ] && [ "$(meta "$id" 2)" = full ] && { echo "SKIPPED (--quick)"; return; }
  [ -n "$ONLY" ] && [[ "$ONLY" != *",$id,"* ]] && { echo "SKIPPED (not in --only)"; return; }
  case ",$needs," in *,root,*) [ $IS_ROOT -eq 1 ] || { echo "SKIPPED (needs root: S2 runs the witness under setpriv, which needs CAP_SETPCAP; run the kit as root on a throwaway VM)"; return; } ;; esac
  case ",$needs," in *,ptrace,*) [ $PTRACE_OK -eq 1 ] || { echo "SKIPPED (needs ptrace: $PTRACE_WHY)"; return; } ;; esac
  case ",$needs," in *,net,*) [ $NET_OK -eq 1 ] || { echo "SKIPPED (needs network: $NET_WHY)"; return; } ;; esac
  case ",$needs," in *,java,*) command -v java >/dev/null || { echo "SKIPPED (needs java for TLC)"; return; } ;; esac
  if [ "$(meta "$id" 4)" = yes ] && [ ${#INTERPS[@]} -eq 0 ]; then
    echo "SKIPPED (no interpreter matches a recorded reference environment; see preflight.out)"; return
  fi
}

run_one() {   # run_one <id> <interpreter or ->
  local id="$1" p="$2" label="-" log rc t0 t1 secs ssl res exp found
  if [ "$p" != - ]; then label="${IVER[$p]}"; log="$OUT/logs/$id.py${label}.out"; else p="$PYMAIN"; log="$OUT/logs/$id.out"; fi
  ssl="${ISSL[$p]:-}"
  mkdir -p "$WORK/$id"
  t0=$(date +%s)
  {
    echo "# $id: $(meta "$id" 5)"
    echo "# commit $COMMIT"
    echo "# git status --porcelain: $STATUS_LINE"
    echo "# started $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(nproc) CPUs, $(uname -r), uid $(id -u), load $(cut -d' ' -f1-3 /proc/loadavg)"
    echo "# interpreter $p: Python ${IVER[$p]:-?} / ${ssl:-?}"
    echo "# limit $(limit "$id") s; repo $REPO"
  } >"$log"
  TMPDIR="$WORK/$id" timeout --kill-after=30 "$(limit "$id")" bash -c "$(declare -f run_cmd py cargo_k); WORK='$WORK/$id' REPO='$REPO' OUT='$OUT'; run_cmd '$id' '$p'" >>"$log" 2>&1
  rc=$?
  t1=$(date +%s); secs=$((t1 - t0))
  echo "# exit status $rc after $secs s" >>"$log"
  # Reap anything the step left running under its work dir (a hung witness holds a log open).
  pkill -9 -f -- "$WORK/$id/" 2>/dev/null || true
  { read -r exp; read -r found; } < <(check "$id" "$log" "$rc" "$ssl" "$label")
  if [ "$rc" = 0 ] && [ "$found" = yes ]; then res=PASS; N_PASS+=1; else res=FAIL; N_FAIL+=1; fi
  [ "$rc" = 124 ] || [ "$rc" = 137 ] && res="FAIL (time limit)"
  row "$id" "$label" "$rc" "$exp" "$found" "$secs" "$res"
  printf '%-24s %-8s exit %-4s %-6s %5ss  %s\n' "$id" "$label" "$rc" "${found%% *}" "$secs" "$res"
}

echo "# steps ($([ $QUICK -eq 1 ] && echo quick || echo full) mode), logs in $OUT/logs"
for id in "${STEPS[@]}"; do
  why="$(skip_reason "$id")"
  if [ -n "$why" ]; then
    N_SKIP+=1
    row "$id" "-" "-" "$(python3 -I -c 'import json,sys; s=[x for x in json.load(open(sys.argv[1]))["steps"] if x["id"]==sys.argv[2]][0]; i=s["expect"][0]; k=[x for x in ("line","re","exit","absent_re") if x in i]; print(("exit "+str(i["exit"]) if k and k[0]=="exit" else str(i[k[0]]) if k else "ordered lines")[:44])' "$EXPECTED" "$id")" "-" "0" "$why"
    printf '%-24s %-8s %s\n' "$id" "-" "$why"
    continue
  fi
  if [ "$(meta "$id" 4)" = yes ]; then
    for p in "${INTERPS[@]}"; do run_one "$id" "$p"; done
  else
    run_one "$id" -
  fi
done

# ---- 5. Summary and checksums -----------------------------------------------------------------
AFTER="$(git -C "$REPO" status --porcelain --untracked-files=all)"
if [ $CHK_RC -ne 0 ] || [ $N_FAIL -gt 0 ]; then RESULT="NOT REPRODUCED"; EXIT=1
elif [ $N_SKIP -gt 0 ]; then RESULT="INCOMPLETE (no step failed; $N_SKIP skipped)"; EXIT=2
else RESULT="REPRODUCED (every step PASS on this machine; Measured, not a proof)"; EXIT=0; fi
SUM="$OUT/summary.txt"
{
  echo "# verify-kit summary"
  echo "# commit $COMMIT"
  echo "# git status --porcelain: $STATUS_LINE (after the run: $([ -z "$AFTER" ] && echo clean || echo "$(wc -l <<<"$AFTER") entries"))"
  echo "# mode: $([ $QUICK -eq 1 ] && echo quick || echo full); machine: $(nproc) CPUs, $(uname -r), uid $(id -u)"
  echo "# finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "# $(tail -1 "$CHK")"
  echo "# interpreters (recorded environments): ${INTERPS[*]:-none}"
  echo "# hosted CI: not observed by this kit; see scripts/verify-kit/README.md"
  printf '%-24s %-8s %-5s %-50s %-6s %6s  %s\n' step interp exit expected found secs result
  while IFS=$'\t' read -r a b c d e f g; do
    printf '%-24s %-8s %-5s %-50s %-6s %6s  %s\n' "$a" "$b" "$c" "$d" "${e%% *}" "$f" "$g"
  done <"$ROWS"
  echo "# totals: PASS $N_PASS  FAIL $N_FAIL  SKIPPED $N_SKIP"
  echo "# result: $RESULT"
} >"$SUM"
rm -f "$ROWS"
echo
cat "$SUM"
(cd "$OUT" && find . -type f ! -name SHA256SUMS ! -path './work/*' ! -path './s1-logs/*' -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
echo "# evidence: $OUT (send summary.txt, preflight.out, checksums.out, manifest-result.tsv, logs/ and SHA256SUMS)"
exit $EXIT
