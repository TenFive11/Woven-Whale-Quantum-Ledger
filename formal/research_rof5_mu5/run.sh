#!/usr/bin/env bash
# Run TLC on one module of this directory with one of its configs.
#   usage: formal/research_rof5_mu5/run.sh <module.tla> <cfg/name.cfg> [extra TLC args...]
#   e.g.   formal/research_rof5_mu5/run.sh WeaveUnAskFixed.tla cfg/fixed_cap5_1pair.cfg -deadlock
#          formal/research_rof5_mu5/run.sh supplied/WeaveUnAsk.tla cfg/weave_supplied.cfg
# Runs in a temporary directory, so nothing is written into the repo. Uses the tla2tools
# v1.7.4 jar that formal/tlc/run.sh downloads into formal/tlc/.tools (run that script, or
# formal/tlc/run_core.sh, once first). WORKERS sets the number of TLC workers (default 2).
set -euo pipefail
readonly HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly JAR="$HERE/../tlc/.tools/tla2tools.jar"
if (( $# < 2 )); then
  sed -n '2,7p' "${BASH_SOURCE[0]}" >&2
  exit 2
fi
module="$1"; cfg="$2"; shift 2
[[ -f "$HERE/$module" ]] || { echo "no module: $HERE/$module" >&2; exit 2; }
[[ -f "$HERE/$cfg" ]] || { echo "no config: $HERE/$cfg" >&2; exit 2; }
[[ -f "$JAR" ]] || { echo "no TLC jar at $JAR: run formal/tlc/run_core.sh once to fetch it" >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$HERE"/*.tla "$work/"
cp "$HERE/$module" "$work/"
cp "$HERE/$cfg" "$work/run.cfg"
cd "$work"
JAVA_TOOL_OPTIONS= java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers "${WORKERS:-2}" \
  -config run.cfg -metadir "$work/states" "$@" "$(basename "$module")"
