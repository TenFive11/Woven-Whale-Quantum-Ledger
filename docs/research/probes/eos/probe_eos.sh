#!/usr/bin/env bash
# Probes for EOS post claims. Each check fails if the claim is false.
# Usage: probe_eos.sh <eos_checkout_at_063fc30> <empty_scratch_dir>
# Runs EOS from the checkout against a throwaway git repo in <scratch_dir>; never touches this repository.
# Exit code is the number of failed checks. INFO lines are observations, not pass/fail.
set -u
EOSDIR=$1; S=$2; E="python3 -s $EOSDIR/framework/epic.py"
if [ -e "$S" ] && [ -n "$(ls -A "$S")" ]; then echo "refusing: $S is not empty" >&2; exit 99; fi
mkdir -p "$S"; cd "$S"; git init -q r; cd r; git config user.email p@x; git config user.name p
git commit -q --allow-empty -m init
EP=specs/EPIC_001_PRB_PROBE
pass=0; fail=0
ok(){ if [ "$1" = 0 ]; then echo "PASS $2"; pass=$((pass+1)); else echo "FAIL $2"; fail=$((fail+1)); fi; }
$E --repo . init --epic $EP --id EPIC_001_PRB --title Probe >/dev/null 2>&1
for i in 01 02 03; do $E --repo . new S1-$i --epic $EP --title "c$i" --stage S1 >/dev/null 2>&1; done
$E --repo . render --epic $EP >/dev/null 2>&1; git add -A; git commit -qm base

# P1: 20 concurrent claimers on one card -> exactly one winner
for n in $(seq 1 20); do ($E --repo . claim S1-01 --agent a$n --epic $EP >/dev/null 2>&1 && echo W) & done > "$S/winners"; wait
w=$(grep -c W "$S/winners"); [ "$w" = 1 ]; ok $? "P1 concurrent claim: winners=$w (want 1)"

# P2: dependency cycle caught by validate --strict
$E --repo . new S1-04 --epic $EP --title c4 --stage S1 --depends-on S1-05 >/dev/null 2>&1
$E --repo . new S1-05 --epic $EP --title c5 --stage S1 --depends-on S1-04 >/dev/null 2>&1
$E --repo . render --epic $EP >/dev/null 2>&1
out=$($E --repo . validate --strict --epic $EP 2>&1); echo "$out" | grep -qiE 'cycle'; ok $? "P2 cycle detected"

# P2b: broken spec link caught by validate --strict (post line 49)
$E --repo . new S1-06 --epic $EP --title sp --stage S1 --spec docs/missing-spec.md >/dev/null 2>&1
$E --repo . render --epic $EP >/dev/null 2>&1
out=$($E --repo . validate --strict --epic $EP 2>&1); echo "$out" | grep -q "spec 'docs/missing-spec.md'.*not found"; ok $? "P2b broken spec link detected"

# P3: editing an append-only decision is caught vs HEAD
cat >> $EP/_eos/DECISIONS.md <<'D'

## D-20261206-01 — Probe decision for append-only check

- **date/time (ET):** 2026-12-06 09:00
- **by:** Project Owner
- **decision:** Original text.
- **verbatim:** none recorded
- **rationale:** probe
- **supersedes:** []
- **source:** probe
D
git add -A; git commit -qm dec
b=$($E --repo . validate --strict --epic $EP 2>&1 | grep -c 'was edited since HEAD'); [ "$b" = 0 ]; ok $? "P3a no edit finding before the edit (baseline=$b)"
sed -i 's/decision:\*\* Original text\./decision:** Rewritten text./' $EP/_eos/DECISIONS.md
out=$($E --repo . validate --strict --epic $EP 2>&1); echo "$out" | grep -q 'was edited since HEAD; decisions are append-only'; r=$?; ok $r "P3 edited decision detected"; [ $r != 0 ] && echo "$out" | grep -i decision | head -3
git checkout -q -- $EP/_eos/DECISIONS.md

# P4: dashboard refuses non-loopback bind
out=$(timeout 10 $E --repo . site serve --host 0.0.0.0 --port 18765 2>&1); echo "$out" | grep -q 'Refusing to bind'; ok $? "P4 non-loopback bind refused"

# P5: "hash-bound evidence goes stale the moment an underlying file changes" (post line 49), for card evidence
echo v1 > ev.txt; $E --repo . new S1-09 --epic $EP --title ev --stage S1 --evidence ev.txt >/dev/null 2>&1
$E --repo . render --epic $EP >/dev/null 2>&1; git add -A; git commit -qm ev
$E --repo . claim S1-09 --agent z --epic $EP >/dev/null 2>&1; $E --repo . release S1-09 --agent z --status done --note ok --epic $EP >/dev/null 2>&1
git add -A; git commit -qm rel; echo v2 > ev.txt; git commit -qam modify
$E --repo . stale --strict >/dev/null 2>&1; m=$?
rm ev.txt; $E --repo . stale --strict >/dev/null 2>&1; d=$?; git checkout -q -- ev.txt
[ $d != 0 ]; ok $? "P5a deleted card evidence flagged by stale --strict (exit $d)"
echo "INFO P5b modified card evidence: stale --strict exit $m (non-zero would mean hash-bound; 0 = existence check only)"

# P6: demo has 16 epics and 152 cards (post line 79)
ne=$(find $EOSDIR/examples/showcase-demo -type d -name _eos | wc -l)
nc=$(find $EOSDIR/examples/showcase-demo -path '*/_eos/work/*.md' | wc -l)
[ "$ne" = 16 ] && [ "$nc" = 152 ]; ok $? "P6 demo epics=$ne cards=$nc (want 16, 152)"

# P8: "Humans can't accidentally edit running work" (post line 45), via the CLI
$E --repo . claim S1-03 --agent holder --epic $EP >/dev/null 2>&1
$E --repo . status S1-03 todo --epic $EP --note takeover --agent other >/dev/null 2>&1; x=$?
st=$(grep -E '^status:' $EP/_eos/work/S1-03.md); ag=$(grep -E '^agent:' $EP/_eos/work/S1-03.md)
echo "INFO P8 CLI status by a non-holder on a claimed card: exit $x, card now '$st' '$ag' (refused would mean CLI-enforced lock)"

# P7: no outbound network/LLM code paths outside the optional chat module
hits=$(grep -lE 'urllib\.request|http\.client|urlopen|import requests|socket\.create_connection' $EOSDIR/framework/*.py | xargs -n1 basename | tr '\n' ' '); echo "INFO P7 network-capable modules: ${hits:-none}"

echo "PASS $pass FAIL $fail"; exit $fail
