#!/usr/bin/env bash
# Verify the Woven-Whale-Quantum-Ledger package at $REV at another site, offline.
#   usage: ./verify.sh [--quick]      (run from the directory holding this script)
# Needs: bash, coreutils, git, xz, tar, patch, Node >= 22.18 with npm, CPython 3.12 or 3.13,
# the openssl CLI and libcrypto 3.x, Java >= 11, and Rust 1.97.0 (the kernel's
# rust-toolchain.toml selects it): through rustup, or from the separately checksummed companion
# archive rust-toolchain-1.97.0-<target>.tar.xz, installed as REPRODUCE.md says. No network: npm
# installs from offline/npm-cache.tar.xz, cargo builds from offline/cargo-vendor.tar.xz, TLC runs
# from offline/tla2tools-1.7.4.jar.
# The source of this script is scripts/package/verify.sh; build-package.sh sets REV and BRANCH
# below to the packaged commit. The expected counts in the steps are those recorded at REV.
# failing-first.mjs, failing-first.json and secret-scan.mjs sit beside it in the package.
# --quick skips the long steps: the two 826-stop crash matrices, the fence search, the 200,000-step
# kernel extended run and the TLC runs of a minute or more.
# Prints PASS or FAIL per step; logs go to ./verify-logs/. Exit status: number of failed steps.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REV=a616149
BRANCH=claude/superpowers-workflow-install-jfz2iv
QUICK=0; [ "${1:-}" = "--quick" ] && QUICK=1
LOGS="$HERE/verify-logs"; rm -rf "$LOGS"; mkdir -p "$LOGS"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
FAILS=0
# A git config of its own, so the site's (commit signing, hooks, templates) cannot change results.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$WORK/gitconfig"
git config --global user.name "verify" && git config --global user.email "verify@localhost" &&
  git config --global commit.gpgsign false && git config --global tag.gpgsign false &&
  git config --global init.defaultBranch main
# Output goes to files, never through $(...): a test that fails can leave witness daemons running,
# and they would hold a captured pipe open for ever. Every temporary directory is under $WORK, and
# after each step any testnet process started from there is stopped (reap).
reap() { pkill -f -- "$WORK/.*run_p5_multiheight_testnet\.py" >/dev/null 2>&1 || true; }
# expect PATTERN COMMAND...: the command must exit 0 and print a line matching PATTERN (ERE).
expect() { local pat="$1" f rc; shift; f="$(mktemp -p "$WORK")"; "$@" > "$f" 2>&1; rc=$?; cat "$f"
  [ "$rc" -eq 0 ] || { echo "verify.sh: exit $rc"; return 1; }
  grep -qE -- "$pat" "$f" || { echo "verify.sh: no line matching: $pat"; return 1; }; }
# expect_fail PATTERN COMMAND...: the command must exit non-zero and print a line matching PATTERN.
expect_fail() { local pat="$1" f rc; shift; f="$(mktemp -p "$WORK")"; "$@" > "$f" 2>&1; rc=$?; cat "$f"
  [ "$rc" -ne 0 ] || { echo "verify.sh: expected a failure, got exit 0"; return 1; }
  grep -qE -- "$pat" "$f" || { echo "verify.sh: no line matching: $pat"; return 1; }; }
step() { # name, command...
  local name="$1"; shift; local t0=$SECONDS rc
  if "$@" > "$LOGS/$name.log" 2>&1; then echo "PASS  $name  ($((SECONDS - t0)) s)"
  else rc=$?; echo "FAIL  $name  (exit $rc, see verify-logs/$name.log)"; FAILS=$((FAILS + 1)); fi
  reap
}

# ---- 1. Integrity -----------------------------------------------------------------------------
cd "$HERE"
step sha256sums sha256sum -c SHA256SUMS
git clone -q "woven-ledger-$REV.bundle" "$WORK/repo" -b "$BRANCH"
REPO="$WORK/repo"
same_tree() { git -C "$REPO" rev-parse --short=7 HEAD | grep -qx "$REV" && diff -r -x .git "$REPO" "$HERE/woven-ledger-$REV"; }
step source_tree_equals_bundle_head same_tree
step bundle_fsck git -C "$REPO" fsck --no-progress
refs() { git -C "$REPO" rev-parse v0.0-pre-p0-baseline^{commit} | grep -qx 80ca7c01970b01a86bd622381c8f26ca71ca9362 &&
  git -C "$REPO" rev-parse v0.1-research-baseline^{commit} | grep -qx 819f49222501803238a41fe212e3098aa8c2c0ab &&
  git -C "$REPO" rev-parse origin/main | grep -qx 819f49222501803238a41fe212e3098aa8c2c0ab; }
step bundle_has_main_and_baseline_tags refs
# Credentials: every tracked file and every blob reachable from every ref of the bundle's clone,
# for private keys, cloud and service tokens, high-entropy assignments and env or key files
# (secret-scan.mjs, masked output); and the one file known to hold a third-party secret.
nosecrets() { node "$HERE/secret-scan.mjs" --repo "$REPO" &&
  ! git -C "$REPO" log --all --name-only --format= | grep -E '(^|/)src/lib/auth/preview\.ts$'; }
step no_secrets_in_tree_or_history nosecrets
runner_pin() { echo "7fa457b61f74c506d4c4205faafd070e2342d7bffcb451240681a4aab376eb9d  $REPO/verification/run_p5_multiheight_testnet.py" | sha256sum -c; }
step reference_runner_is_the_pinned_one runner_pin

# From here on everything runs in the bundle's clone, a git checkout as in CI (the hook and map
# tests call git). The steps above showed that its tree equals the source tree in the package.
PKG="$REPO"
cd "$PKG"

# ---- 2. App and harness -----------------------------------------------------------------------
mkdir -p "$WORK/npm" && tar -xJf "$HERE/offline/npm-cache.tar.xz" -C "$WORK/npm"
step npm_ci_offline npm ci --offline --cache "$WORK/npm/cache" --no-audit --no-fund
step npm_check_82_tests expect "^PASS 82 +FAIL 0 " npm run check
step claims_ledger_valid expect "^96 of 96 claims" npm run claims

# ---- 3. Rust kernel (offline, from the vendored crates) ---------------------------------------
tar -xJf "$HERE/offline/cargo-vendor.tar.xz" -C "$WORK"
export CARGO_HOME="$WORK/cargo-home"; mkdir -p "$CARGO_HOME"
printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s"\n\n[net]\noffline = true\n' \
  "$WORK/cargo-vendor" > "$CARGO_HOME/config.toml"
export CARGO_TARGET_DIR="$PKG/kernel/target"
inkernel() { ( cd "$PKG/kernel" && "$@" ); }
# Rust 1.97.0: rustup's toolchain, or the companion archive linked or put first on PATH.
step rust_toolchain_1_97_0 expect "^cargo 1\.97\.0 " inkernel cargo --version
lock_pin() { grep -q "$(sha256sum "$PKG/kernel/Cargo.lock" | cut -d' ' -f1)" "$PKG/docs/research/probes/kernel-m1/lock_age.out"; }
step cargo_lock_is_the_recorded_one lock_pin
step cargo_build_release inkernel cargo build --locked --offline --release
step cargo_clippy_no_warnings inkernel cargo clippy --locked --offline --all-targets -- -D warnings
ctest() { local out; out="$(inkernel cargo test --locked --offline 2>&1)" || { printf '%s\n' "$out"; return 1; }; printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -E "^test result" | awk '{p+=$4; f+=$6} END {print "total passed", p, "failed", f; exit !(p == 53 && f == 0)}'; }
step cargo_test_53 ctest
# The kernel steps force the OpenSSL backend, so a missing libcrypto fails instead of dropping out
# of the signature checks; the other suites keep the runner's default backend choice.
export KERNEL_DIFF_BIN="$PKG/kernel/target/release/woven-diff"
kenv() { env WOVEN_ED25519_BACKEND=openssl "$@"; }
intemp() { local d; d="$(mktemp -d -p "$WORK")"; ( cd "$d" && python3 -I "$@" ); }
pyintemp() { local py="$1" d; shift; d="$(mktemp -d -p "$WORK")"; ( cd "$d" && kenv "$py" -I -W error::ResourceWarning "$@" ); }
for py in python3 python3.12 python3.13; do
  command -v "$py" >/dev/null || continue
  [ "$py" = python3 ] || [ "$("$py" -c 'import sys; print(sys.version)')" != "$(python3 -c 'import sys; print(sys.version)')" ] || continue
  step "kernel_parity_80_tests_$py" expect "^Ran 80 tests" pyintemp "$py" "$PKG/verification/test_kernel_parity.py"
done
step kernel_mutant_runner_selftests intemp "$PKG/kernel/mutants/test_run_mutants.py"
step kernel_7_of_7_planted_faults expect "^7 of 7 mutants caught at their intended comparison" \
  kenv python3 -I "$PKG/kernel/mutants/run_mutants.py" "$PKG" "$(mktemp -d -p "$WORK")"
if [ $QUICK -eq 0 ]; then
  ext() { local out want; out="$WORK/extended.out"
    ( cd "$PKG" && kenv python3 -I verification/kernel_parity/run_extended.py --steps 200000 --seed 1990529179 > "$out" 2>"$WORK/extended.err" ) || return 1
    cat "$out"; want="$PKG/docs/research/probes/kernel-m1/extended.out"
    diff <(sed -n '2,6p' "$out") <(sed -n '2,6p' "$want"); }
  step kernel_extended_run_reproduced_seed_1990529179 ext
fi

# ---- 4. Verification suites (Python reference) ------------------------------------------------
mkdir -p formal/tlc/.tools && cp "$HERE/offline/tla2tools-1.7.4.jar" formal/tlc/.tools/tla2tools.jar
jar_sha() { echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  formal/tlc/.tools/tla2tools.jar" | sha256sum -c; }
step tla2tools_sha256 jar_sha
suites() { local d; d="$(mktemp -d -p "$WORK")"; cd "$d" &&
  python3 "$PKG/verification/run_p3_p4_gate_suite.py" &&
  python3 "$PKG/verification/run_woven_v56_verification.py" &&
  python3 "$PKG/verification/run_p3_p4_repaired_suite.py" &&
  cmp woven_p3_p4_repaired_results.json "$PKG/verification/expected/woven_p3_p4_repaired_results.json" &&
  python3 -I "$PKG/verification/test_p4_defects.py" &&
  python3 -I "$PKG/verification/run_p3_p4_rev3_suite.py" &&
  cmp woven_p3_p4_rev3_results.json "$PKG/verification/expected/woven_p3_p4_rev3_results.json"; }
step p3_p4_suites_byte_identical suites
for t in test_ed25519_vectors test_ed25519_libcrypto test_availability_correlated test_p5_adaptive_timeout \
         test_p5_liveness test_p0_f1_f2_controls test_p5_registration test_p5_exact_target \
         test_p5_duplicate_signer test_p5_peer_transport test_p5_witness_anchor test_p5_round_deadline \
         test_p5_hidden_lock; do
  step "$t" intemp "$PKG/verification/$t.py"
done
all_four() { local d; d="$(mktemp -d -p "$WORK")"; ( cd "$d" && python3 -I "$PKG/verification/test_p0_f1_f2_controls.py" --require-all-four ); [ $? -eq 3 ]; }
step p0_require_all_four_exits_3_by_design all_four
step p5_campaigns_c1_c4 intemp "$PKG/verification/run_p5_multiheight_testnet.py"
avail() { python3 -I "$PKG/verification/availability_correlated.py" --json "$WORK/a.json" >/dev/null && cmp "$WORK/a.json" "$PKG/docs/research/probes/availability/availability.json"; }
step availability_json_reproduced avail

# O5.1 (on hold, research only): the regression tests fail on the runner by design and pass on the
# test oracle, which is applied to a temporary copy only.
step o5_1_tests_fail_on_runner_by_design expect_fail "FAILED \(failures=32\)" intemp "$PKG/verification/test_p5_recovery_o5_1.py"
oracle() { local o; o="$(mktemp -d -p "$WORK")/orc"; python3 -I "$PKG/docs/research/probes/recovery-o5-1/oracle.py" "$PKG/verification" "$o" &&
  ( d="$(mktemp -d -p "$WORK")"; cd "$d" && O51_MODULE_DIR="$o" python3 -I "$PKG/verification/test_p5_recovery_o5_1.py" ); }
step o5_1_tests_pass_on_oracle expect "^OK" oracle

# Failing-first: each new test, run on the commit before its change, must fail there with the
# expected assertion failures recorded in failing-first.json (test names and counts), and for no
# other reason: a run that fails on an import, a missing dependency or any other error, or that
# passes, is rejected by failing-first.mjs.
fails_on() { # check name (a key of failing-first.json), commit, test file (repo path), runner...
  local name="$1" c="$2" f="$3"; shift 3; local d log rc; d="$(mktemp -d -p "$WORK")/repo"; log="$(mktemp -p "$WORK")"
  git clone -q "$REPO" "$d" && git -C "$d" checkout -q --detach "$c" && mkdir -p "$d/$(dirname "$f")" && cp "$PKG/$f" "$d/$f" || return 1
  ( cd "$d" && "$@" "$d/$f" ) > "$log" 2>&1; rc=$?; cat "$log"; reap
  node "$HERE/failing-first.mjs" "$HERE/failing-first.json" "$name" "$c" "$f" "$log" "$rc"; }
step registration_test_fails_on_e7e881d fails_on registration_test_fails_on_e7e881d e7e881d verification/test_p5_registration.py python3 -I
step exact_target_test_fails_on_ebc0016 fails_on exact_target_test_fails_on_ebc0016 ebc0016 verification/test_p5_exact_target.py python3 -I
step harness_map_test_fails_on_913f8ec fails_on harness_map_test_fails_on_913f8ec 913f8ec scripts/test/harness-map.test.mjs node --test --test-reporter=tap
step witness_anchor_test_fails_on_5c3fb93 fails_on witness_anchor_test_fails_on_5c3fb93 5c3fb93 verification/test_p5_witness_anchor.py python3 -I
step round_deadline_test_fails_on_75d3d40 fails_on round_deadline_test_fails_on_75d3d40 75d3d40 verification/test_p5_round_deadline.py python3 -I
step round_deadline_test_fails_on_9a4fed9 fails_on round_deadline_test_fails_on_9a4fed9 9a4fed9 verification/test_p5_round_deadline.py python3 -I

# ---- 5. Fence probes --------------------------------------------------------------------------
FL="$PKG/docs/research/probes/fence-limits"
step fence_limits_probe intemp "$FL/limits_probe.py" "$PKG/verification"
limits_before() { local d; d="$(mktemp -d -p "$WORK")"; git -C "$REPO" archive b30f8f2 verification | tar -x -C "$d" && ( cd "$d" && python3 -I "$FL/limits_probe.py" "$d/verification" ); [ $? -eq 1 ]; }
step fence_limits_shown_on_b30f8f2 limits_before
step cluster_stop_at_commit intemp "$FL/cluster_crash_at_commit.py" "$PKG/verification" "$(mktemp -d -p "$WORK")/work" resumed
race() { expect "^stale_copy_seq2: quarantined$" intemp "$FL/registration_race_probe.py" "$PKG/verification" &&
  expect "^RESULT: limit not shown$" intemp "$FL/registration_race_probe.py" "$PKG/verification"; }
step registration_race_stale_copy_quarantined race
if [ $QUICK -eq 0 ]; then
  CM="^SUMMARY: 826 cases, 0 with anomalies, 0 waited for a fourth witness, 42 exact-target waits \(change 35\)"
  step crash_matrix_826_registration expect "$CM" python3 -I "$FL/crash_matrix.py" "$PKG/verification" "$(mktemp -d -p "$WORK")" --jobs 3 --registration
  step crash_matrix_826_registration_anchored expect "$CM.*anchored, recovery off" \
    python3 -I "$FL/crash_matrix.py" "$PKG/verification" "$(mktemp -d -p "$WORK")" --jobs 3 --registration --anchored
  step fence_search_300_change35 expect "^schedules=300 .* rule27=False directed=False violations=0 " \
    python3 -I "$FL/fence_search.py" "$PKG/verification" 1000 300 --quiet
fi

# ---- 6. Models --------------------------------------------------------------------------------
cd "$PKG"
probes="docs/research/probes/rule-of-five"
same() { python3 -I "$probes/$1" | diff - "$probes/$2"; }
step model_rule_of_five same rule_of_five_model.py rule_of_five_output.txt
step model_unasking same unasking_rules_model.py unasking_rules_output.txt
step model_exact_checks same exact_checks.py exact_checks_output.txt
rof5() { python3 -I docs/research/probes/rof5-mu5/independent_probes.py | diff - docs/research/probes/rof5-mu5/independent_probes_output.txt; }
step rof5_mu5_independent_probes rof5
tlc_safe() { expect "Model checking completed. No error has been found." formal/tlc/run_core.sh "$1" "$2"; }
tlc_violated() { formal/tlc/run_core.sh "$1" "$2" | grep -q "Invariant $3 is violated"; }
step tlc_unask_r2_both_safe tlc_safe WovenP2_Unask.tla unask_4x1_r2_both.cfg
step tlc_unask_none_violated tlc_violated WovenP2_Unask.tla unask_4x1_none_agreement.cfg Inv_Agreement
step tlc_unaskcrash_r2_both_safe tlc_safe WovenP2_UnaskCrash.tla unaskcrash_4x1_r2_both.cfg
step tlc_localcap_violated tlc_violated WovenP2_LocalCap.tla localcap_1x1_K5.cfg Inv_Agreement
step tlc_rof5_mu5_quick formal/research_rof5_mu5/run_all.sh quick

# Witness fence models (formal/witness_fence): safe means complete with no error; violated means
# TLC reports the named invariant violated (a control, or a reachability check).
wsafe() { expect "Model checking completed. No error has been found." env WORKERS=3 formal/witness_fence/run.sh "$1" "cfg/$2.cfg"; }
wviolated() { WORKERS=3 formal/witness_fence/run.sh "$1" "cfg/$2.cfg" | grep -q "Invariant $3 is violated"; }
# Change 35 (exact target) against change 32.
step wf_exact_wipe_stray_safe wsafe WitnessFence.tla x_wipe_stray_after1
step wf_pooled_min0_wipe_stray_violated wviolated WitnessFence.tla r_wipe_stray_after1_min0 NoConflict
step wf_exact_restore_two_faults_violated wviolated WitnessFence.tla x_restore NoConflict
step wf_exact_stray_refill_two_wipes_violated wviolated WitnessFence.tla xs2r_wipe_stray NoConflict
sed 's/^    SignedBacked$/    SignedBacked\n    NoConflictBacked/' formal/witness_fence/cfg/x_wipe_stray_after1.cfg > formal/witness_fence/cfg/x_wipe_stray_after1.backed.cfg
step wf_exact_wipe_stray_backed_violated wviolated WitnessFence.tla x_wipe_stray_after1.backed NoConflictBacked
[ $QUICK -eq 0 ] && step wf_exact_one_liar_safe wsafe WitnessFence.tla x1_f1_liar
# Witness anchor (change 36).
step wa_exact_restore_safe wsafe WitnessAnchor.tla an_restore
step wa_exact_restore_control_violated wviolated WitnessAnchor.tla ac_restore NoConflict
step wa_two_live_restore_safe wsafe WitnessAnchor.tla an_f2r_restore
step wa_two_live_restore_control_violated wviolated WitnessAnchor.tla ac_f2r_restore NoConflict
step wa_two_live_wipe_stray_control_violated wviolated WitnessAnchor.tla ac_f2r_wipe_stray NoConflict
step wa_anchor_rollback_violated wviolated WitnessAnchor.tla an_rollback_restore NoConflict
if [ $QUICK -eq 0 ]; then
  step wa_stray_refill_safe wsafe WitnessAnchor.tla an_s2r_wipe_stray
  step wa_two_live_wipe_stray_safe wsafe WitnessAnchor.tla an_f2r_wipe_stray
  step wa_seed_two_of_three_violated wviolated WitnessAnchor.tla an1_liar_replace_seed2 NoConflict
fi
# O5.1 recovery (research only): reachability checks (each must be violated) and controls.
step wr_reach_recovers wviolated WitnessRecovery.tla rcr_recovers NeverRecovers
step wr_reach_resumes_after_mid_crash wviolated WitnessRecovery.tla rcr_mid_crash_resumes NeverResumesAfterMidCrash
step wr_reach_silent_ahead wviolated WitnessRecovery.tla rcr_silent_ahead NeverAuthorisesWithSilentAhead
step wr_control_need2_violated wviolated WitnessRecovery.tla rcx_liar_need2 SignedBacked
step wr_control_nocheck_violated wviolated WitnessRecovery.tla rcx_liar_nocheck NeverForgets
step wrc_reach_silent_conflict wviolated WitnessRecoveryChecks.tla rck_silent_conflict NeverAuthorisesWithSilentConflict
step wrc_reach_silent_honest_ahead wviolated WitnessRecoveryChecks.tla rck_silent_honest_ahead NeverAuthorisesWithSilentHonestAhead
# O5.1 promotion gate across a re-enrolment (WitnessRecoveryTime.tla).
step wrt_reach_recovers wviolated WitnessRecoveryTime.tla rtr_recovers NeverRecovers
step wrt_reach_after_reenrol wviolated WitnessRecoveryTime.tla rtr_recovers_after_reenrol NeverRecoversAfterReenrolment
step wrt_reach_pause_after_apply wviolated WitnessRecoveryTime.tla rtr_pause_after_apply NeverStartsLongAfterApply
step wrt_reach_backs_k wviolated WitnessRecoveryTime.tla rtr_backs_k NeverBacksK
if [ $QUICK -eq 0 ]; then
  step wrt_gen_only_atomic_safe wsafe WitnessRecoveryTime.tla rt_gen_only_atomic
  step wrt_noliar_ttl_long_safe wsafe WitnessRecoveryTime.tla rt_noliar_ttl_long
  step wrt_ttl3_q4_s0_safe wsafe WitnessRecoveryTime.tla rt_ttl3_q4_s0
  step wrt_ttl3_spread3_safe wsafe WitnessRecoveryTime.tla rt_ttl3_spread3
  step wrt_ttl_only_nogen_safe wsafe WitnessRecoveryTime.tla rt_ttl_only_nogen
  step wrt_ttl4_q4_s0_violated wviolated WitnessRecoveryTime.tla rt_ttl4_q4_s0 NoConflictingStartsRec
  step wrt_ttl3_spread_unbounded_violated wviolated WitnessRecoveryTime.tla rt_ttl3_spread_unbounded NoConflictingStartsRec
  step wrt_ctl_ttl_long_stale_violated wviolated WitnessRecoveryTime.tla rt_ctl_ttl_long_stale NoConflictingStartsRec
fi

echo; echo "FAILED STEPS: $FAILS"
exit "$FAILS"
