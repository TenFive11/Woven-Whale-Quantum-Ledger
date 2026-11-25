#!/usr/bin/env bash
# Run every config of this directory and compare each outcome with the one recorded below.
#   usage: formal/research_rof5_mu5/run_all.sh            (about 20 minutes on 2 workers)
#          formal/research_rof5_mu5/run_all.sh quick      (leaves out the four runs over a minute)
# Prints one line per run and exits 1 if any outcome differs. expected_results.txt is the
# saved output of a full run. HOLDS means TLC finished the whole state graph without a
# violation; it says nothing beyond the constants of that config.
set -uo pipefail
readonly HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mode="${1:-full}"
bad=0
# module | config | expected outcome | slow?
runs=(
"supplied/WeaveUnAsk.tla|weave_supplied|ERROR:Lexical error|"
"WeaveUnAskAscii.tla|weave_supplied|ERROR:the identifier status is either undefined or not an operator|"
"WeaveUnAskProbes.tla|weave_own_invariants|HOLDS|"
"WeaveUnAskProbes.tla|weave_probe_MonotonicFinalized|HOLDS|"
"WeaveUnAskProbes.tla|weave_probe_RuleCanAct|VIOLATES:Invariant RuleCanAct|"
"WeaveUnAskProbes.tla|weave_probe_FinalizedKeepsFinalStatus|VIOLATES:Invariant FinalizedKeepsFinalStatus|"
"WeaveUnAskProbes.tla|weave_probe_FinalizedWereAsked|VIOLATES:Invariant FinalizedWereAsked|"
"WeaveUnAskProbes.tla|weave_probe_SupersededStays|VIOLATES:Action property SupersededStays|"
"WeaveUnAskFixed.tla|fixed_cap2_2pairs|HOLDS|"
"WeaveUnAskFixed.tla|fixed_cap5_1pair|HOLDS|"
"WeaveUnAskFixed.tla|fixed_reach_RuleNeverFires|VIOLATES:Invariant RuleNeverFires|"
"WeaveUnAskFixed.tla|fixed_reach_NeverReframed|VIOLATES:Invariant NeverReframed|"
"WeaveUnAskFixed.tla|fixed_reach_NeverSuperseded|VIOLATES:Invariant NeverSuperseded|"
"WeaveUnAskFixed.tla|fixed_mutant_unask_final|VIOLATES:Invariant FinalOnRecord|"
"WeaveUnAskFixed.tla|fixed_mutant_refinalize|VIOLATES:Action property FinalIsForever|"
"WeaveUnAskFixed.tla|fixed_mutant_ask_when_closed|VIOLATES:Action property AskNeedsBudgetAndOpenPair|"
"WeaveUnAskFixed.tla|fixed_mutant_no_cap|VIOLATES:Action property AskNeedsBudgetAndOpenPair|"
"WeaveUnAskFixed.tla|fixed_mutant_reask|VIOLATES:Action property MuIsTerminal|"
"supplied/WovenP2_Mu5_Spec.tla|mu5_supplied|ERROR:Couldn't resolve prefix operator symbol|"
"Mu5WithNext.tla|mu5_withnext_1x1_byz|ERROR:The following variable is not assigned: precommits|"
"Mu5Fixed.tla|mu5_1x1_both_safe|HOLDS|"
"Mu5Fixed.tla|mu5_1x1_either_safe|HOLDS|"
"Mu5Fixed.tla|mu5_1x1_both_wedge|VIOLATES:Invariant NotWedged|"
"Mu5Fixed.tla|mu5_1x1_either_wedge|VIOLATES:Invariant NotWedged|"
"Mu5Fixed.tla|mu5_4x1_in_bound_both_r0|HOLDS|slow"
"Mu5Fixed.tla|mu5_4x1_in_bound_either_r0|HOLDS|slow"
"Mu5Fixed.tla|mu5_4x1_warp_over_both_r0|HOLDS|"
"Mu5Fixed.tla|mu5_4x1_warp_over_either_r0|VIOLATES:Invariant NoCommitAndMu|slow"
"Mu5Fixed.tla|mu5_4x1_warp_over_either_r4|VIOLATES:Invariant NoCommitAndMu|slow"
)
for row in "${runs[@]}"; do
  IFS='|' read -r module cfg expected slow <<< "$row"
  if [[ "$mode" == quick && -n "$slow" ]]; then
    echo "skipped  $cfg ($module): slow run, not part of 'quick'"
    continue
  fi
  log="$(mktemp)"
  "$HERE/run.sh" "$module" "cfg/$cfg.cfg" -deadlock > "$log" 2>&1
  distinct="$(grep -o '[0-9]* distinct states found' "$log" | tail -1 | grep -o '^[0-9]*')"
  depth="$(grep -o 'depth of the complete state graph search is [0-9]*' "$log" | grep -o '[0-9]*$')"
  trace="$(grep -c '^State [0-9]*:' "$log")"
  kind="${expected%%:*}"; what="${expected#*:}"
  case "$kind" in
    HOLDS)    if grep -q 'Model checking completed. No error has been found.' "$log" && grep -q ' 0 states left on queue' "$log"; then got="HOLDS, complete: ${distinct} distinct states, depth ${depth}"; ok=1; else got="did not complete without error"; ok=0; fi ;;
    VIOLATES) if grep -q "Error: ${what} is violated" "$log"; then got="${what} violated, ${trace}-state trace"; ok=1; else got="${what} NOT violated"; ok=0; fi ;;
    ERROR)    if grep -qF "$what" "$log" && ! grep -q 'No error has been found' "$log"; then got="TLC stops: ${what}"; ok=1; else got="expected error not seen: ${what}"; ok=0; fi ;;
  esac
  if (( ok )); then echo "ok       $cfg ($module): $got"; else echo "MISMATCH $cfg ($module): $got"; bad=1; fi
  rm -f "$log"
done
exit "$bad"
