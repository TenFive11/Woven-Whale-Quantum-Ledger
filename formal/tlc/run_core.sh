#!/usr/bin/env bash
# Run TLC on a module from formal/formal_p2_corrected with one of its configs.
#   usage: formal/tlc/run_core.sh <module.tla> <config.cfg> [extra TLC args...]
#   e.g.   formal/tlc/run_core.sh WovenP2_Unask.tla unask_4x1_either.cfg
#          formal/tlc/run_core.sh WovenP2_Core.tla p2_1x1_crash.cfg
#          WORKERS=2 formal/tlc/run_core.sh WovenP2_Unask.tla unask_4x4_either.cfg
# Runs in a temporary directory, so nothing is written into the repo.
# Uses the tla2tools v1.7.4 jar that run.sh downloads into formal/tlc/.tools.
set -euo pipefail
readonly HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SPEC_DIR="$HERE/../formal_p2_corrected"
readonly JAR="$HERE/.tools/tla2tools.jar"
readonly JAR_URL="https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
readonly JAR_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

if (( $# < 2 )); then
  sed -n '2,7p' "${BASH_SOURCE[0]}" >&2
  exit 2
fi
module="$1"; cfg="$2"; shift 2
[[ -f "$SPEC_DIR/$module" ]] || { echo "no module: $SPEC_DIR/$module" >&2; exit 2; }
[[ -f "$SPEC_DIR/$cfg" ]] || { echo "no config: $SPEC_DIR/$cfg" >&2; exit 2; }

if [[ ! -f "$JAR" ]]; then
  mkdir -p "$(dirname "$JAR")"
  curl -fsSL -o "$JAR.tmp" "$JAR_URL"
  echo "$JAR_SHA256  $JAR.tmp" | sha256sum -c --quiet
  mv "$JAR.tmp" "$JAR"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$SPEC_DIR"/*.tla "$work/"
cp "$SPEC_DIR/$cfg" "$work/run.cfg"
cd "$work"
java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers "${WORKERS:-auto}" \
  -config run.cfg -metadir "$work/states" "$@" "$module"
