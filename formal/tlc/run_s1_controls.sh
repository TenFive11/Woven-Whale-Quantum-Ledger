#!/usr/bin/env bash
# The S1 / O3 permanent controls (docs/research/probes/s1-induction/README.md, section 5.6), run
# through run_core.sh with one TLC worker, each checked against its expected outcome:
#   must-fail: TLC exits non-zero and reports `Error: Invariant <name> is violated` for the named
#              invariant, and does not report "No error has been found";
#   must-pass: TLC exits 0 and reports "Model checking completed. No error has been found.",
#              with no `Error:` line.
#   usage: formal/tlc/run_s1_controls.sh [log-dir]
# With a log dir, each control's full TLC output is kept there as <config>.log. Exit status 0
# only if every control has its expected outcome; 1 on any mismatch (each one is printed).
# A must-pass control here is either the blind spot of section 5.6 (it passes and is
# uninformative: a planted Weft-count bug passes it) or the unmutated partner of a must-fail
# mutant, which shows that the mutant's failure comes from the mutation.
set -uo pipefail
readonly HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly JAR="$HERE/.tools/tla2tools.jar"
readonly CAP_S="${S1_CONTROL_TIMEOUT_S:-900}"
logdir="${1:-}"
[[ -z "$logdir" ]] || mkdir -p "$logdir"

# expectation | module | config | invariant (must-fail only) | role
readonly CONTROLS=(
  "fail|WovenP2_InductiveLocal.tla|ind_local_J3_r2_v2_unsafe.cfg|J3|UNSAFE_UNLOCK, local model"
  "fail|WovenP2_Inductive.tla|ind_global_4x1ctl_r2_J3_safety.cfg|Inv_QuorumBarrier|both axes over the bound"
  "fail|WovenP2_Inductive.tla|ind_msg_1x4ctl_r1.cfg|Inv_QuorumBarrier|both axes over the bound, 1 round"
  "fail|WovenP2_Inductive.tla|ind_msg_1x4ctl_r2.cfg|Inv_QuorumBarrier|both axes over the bound, 2 rounds"
  "fail|WovenP2_Inductive.tla|ind_msg_4x4reg3_r1.cfg|Inv_QuorumBarrier|Regime 3"
  "fail|WovenP2_Inductive.tla|ind_global_4x1ctl_r2_J3_noconflict.cfg|NoConflict|review M5"
  "fail|WovenP2_Inductive.tla|ind_msg_1x4ctl_r2_noconflict.cfg|NoConflict|review M5"
  "fail|WovenP2_InductiveLocal.tla|ind_local_nodec_J2_r3_v2_unsafe.cfg|J2|review M6, decision-erased model"
  "fail|WovenP2_Inductive.tla|ind_global_1x1e_r2_J3_anybyz_mutant.cfg|J3|review I1 mutant, every Byzantine subset"
  "fail|WovenP2_Inductive.tla|ind_global_2x1e_r1_J3_anybyz_mutant.cfg|J3|review I1 mutant, the reviewer's roster"
  "fail|WovenP2_InductiveLocal.tla|ind_local_J3_r2_v2_mutant.cfg|J3|re-review N5 mutant, local model"
  "pass|WovenP2_Inductive.tla|ind_global_2x1e_r1_J3_maxbyz_mutant.cfg|-|blind spot: the I1 mutant under full Byzantine sets passes (uninformative)"
  "pass|WovenP2_Inductive.tla|ind_global_1x1e_r2_J3_anybyz.cfg|-|unmutated partner of ind_global_1x1e_r2_J3_anybyz_mutant"
  "pass|WovenP2_Inductive.tla|ind_global_2x1e_r1_J3_anybyz.cfg|-|unmutated partner of ind_global_2x1e_r1_J3_anybyz_mutant"
  "pass|WovenP2_InductiveLocal.tla|ind_local_J3_r2_v2.cfg|-|unmutated partner of ind_local_J3_r2_v2_mutant"
  # Added 2026-11-30 (S1 caveat N1, proof.md): the decision-erased global model (Lemma E).
  "fail|WovenP2_InductiveErased.tla|ind_erased_1x1e_r2_J2_mutant.cfg|J2|I1 mutant, decision-erased global model"
  "fail|WovenP2_InductiveErased.tla|ind_erased_2x1e_r1_J2_mutant.cfg|J2|I1 mutant, decision-erased, two honest validators"
  "fail|WovenP2_InductiveErased.tla|ind_erased_2x1e_r2_J2_mutant.cfg|J2|I1 mutant, N1 roster at MaxRound 1"
  "fail|WovenP2_InductiveErased.tla|ind_erased_1x1e_r2_J2_unsafe.cfg|J2|UNSAFE_UNLOCK, decision-erased global model"
  "fail|WovenP2_InductiveErased.tla|ind_erased_2x1e_r2_J2_unsafe.cfg|J2|UNSAFE_UNLOCK, N1 roster at MaxRound 1"
  "pass|WovenP2_InductiveErased.tla|ind_erased_1x1e_r2_J2.cfg|-|unmutated partner of ind_erased_1x1e_r2_J2_mutant"
  "pass|WovenP2_InductiveErased.tla|ind_erased_2x1e_r1_J2.cfg|-|unmutated partner of ind_erased_2x1e_r1_J2_mutant"
  "pass|WovenP2_InductiveErased.tla|ind_erased_2x1e_r2_J2.cfg|-|N1: two honest validators, every Byzantine prevote subset, MaxRound 1"
  "pass|WovenP2_InductiveLemmas.tla|ind_lemma_frame_2x1e_r1_anybyz.cfg|-|proof.md lemma L4 (frame), action property"
  "pass|WovenP2_InductiveLemmas.tla|ind_lemma_resume_1x1e_r4.cfg|-|proof.md lemma L3 (Resume maximum), action property"
)

echo "# formal/tlc/run_s1_controls.sh, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if git -C "$HERE" rev-parse HEAD >/dev/null 2>&1; then
  echo "# commit $(git -C "$HERE" rev-parse HEAD)"
  st="$(git -C "$HERE" status --porcelain)"
  if [[ -z "$st" ]]; then echo "# git status: clean"; else echo "# git status: NOT clean"; echo "$st" | sed 's/^/#   /'; fi
else
  echo "# not a git checkout"
fi
if [[ -f "$JAR" ]]; then echo "# tla2tools.jar sha256 $(sha256sum "$JAR" | cut -d' ' -f1)"; fi
echo "# $(java -version 2>&1 | grep -v '^Picked up' | head -1)"
echo "# WORKERS=1, cap ${CAP_S}s per control"

mismatch=0
for row in "${CONTROLS[@]}"; do
  IFS='|' read -r want module cfg inv role <<<"$row"
  out="$(mktemp)"
  t0=$SECONDS
  WORKERS=1 timeout "$CAP_S" "$HERE/run_core.sh" "$module" "$cfg" >"$out" 2>&1
  rc=$?
  dt=$((SECONDS - t0))
  [[ -z "$logdir" ]] || grep -v '^Picked up' "$out" >"$logdir/${cfg%.cfg}.log"
  result="$(grep -m1 -E '^Error: |Model checking completed\. No error has been found\.' "$out" || true)"
  states="$(grep -E '^[0-9,]+ states generated, ' "$out" | tail -1 || true)"
  ok=no
  if [[ "$want" == fail ]]; then
    if (( rc != 0 && rc != 124 )) && grep -qE "^Error: Invariant ${inv} is violated" "$out" \
        && ! grep -q 'No error has been found' "$out"; then ok=yes; fi
    expect="violation of $inv"
  else
    if (( rc == 0 )) && grep -q '^Model checking completed. No error has been found.' "$out" \
        && ! grep -q '^Error:' "$out"; then ok=yes; fi
    expect="No error has been found"
  fi
  (( rc == 124 )) && result="timeout after ${CAP_S}s"
  printf '%-4s %-40s %-28s expected %-34s exit %-3s %4ss  %s\n' \
    "$([[ $ok == yes ]] && echo OK || echo MISMATCH)" "$cfg" "$module" "$expect;" "$rc;" "$dt" "${result:-no result line}"
  [[ -z "$states" ]] || echo "     $states"
  echo "     ($role)"
  [[ $ok == yes ]] || mismatch=$((mismatch + 1))
  rm -f "$out"
done

n=${#CONTROLS[@]}
echo "$((n - mismatch)) of $n controls as expected"
(( mismatch == 0 ))
