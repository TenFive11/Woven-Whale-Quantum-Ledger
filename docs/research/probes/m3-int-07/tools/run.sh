#!/usr/bin/env bash
# usage: run.sh NAME CWD CMD...   -> writes $E/NAME.out, appends to $E/runs.tsv
# Optional env: DISPLAY_CMD (header text instead of the argv), NOTE (extra header line).
set -u
E=/home/user/Woven-Whale-Quantum-Ledger/docs/research/probes/m3-int-07
WT=/var/tmp/m3-int-07-wt
REPO=/home/user/Woven-Whale-Quantum-Ledger
SCR=/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/m3int07
name=$1; cwd=$2; shift 2
out="$E/$name.out"
sub() { sed -e "s#$WT#<wt>#g" -e "s#$REPO#<repo>#g" -e "s#$SCR#<scratch>#g"; }
cmdtext=${DISPLAY_CMD:-$(printf '%q ' "$@")}
{
  echo "# $cmdtext" | sub
  echo "# cwd $cwd" | sub
  echo "# worktree commit $(git -C $WT rev-parse HEAD); git status --porcelain: $(s=$(git -C $WT status --porcelain); [ -z "$s" ] && echo clean || echo "$s" | tr '\n' ' ')"
  [ -n "${NOTE:-}" ] && echo "# $NOTE" | sub
  echo "# started $(date -u +%Y-%m-%dT%H:%M:%SZ) on $(nproc) CPUs, $(uname -r), uid $(id -u), load $(cut -d' ' -f1-3 /proc/loadavg)"
} > "$out"
t0=$(date +%s)
( cd "$cwd" && "$@" ) 2>&1 | sub >> "$out"
rc=${PIPESTATUS[0]}
t1=$(date +%s)
echo "# exit status $rc after $((t1-t0)) s" >> "$out"
[ -f "$E/runs.tsv" ] || printf 'command\texit\tfile\n' > "$E/runs.tsv"
printf '%s\t%s\t%s\n' "$(echo "$cmdtext" | sub | tr '\t' ' ')" "$rc" "$name.out" >> "$E/runs.tsv"
echo "$name rc=$rc $((t1-t0))s"
exit $rc
