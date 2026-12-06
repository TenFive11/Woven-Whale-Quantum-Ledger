#!/usr/bin/env bash
# Run the owner's runner on both profiles, one after the other, with no network (unshare -n) and
# at low priority, exactly as docs/research/probes/m3-dec05-runner/README.md section 7 runs it.
# Usage: run_campaigns.sh <dir holding v500 and v510> <results dir outside both>
set -u
base=$(realpath "$1"); res=$(realpath -m "$2"); mkdir -p "$res"
for p in v500 v510; do
  start=$(date -u +%s)
  ( cd "$res" && unshare -n nice -n 19 python3 -E -s -B -W error::ResourceWarning \
      "$base/$p/woven_full_pass/hunt/m3_dec05_next/runner.py" "$res/$p" ) > "$res/$p.console" 2>&1
  echo "$p rc=$? seconds=$(( $(date -u +%s) - start ))" >> "$res/rc.txt"
done
