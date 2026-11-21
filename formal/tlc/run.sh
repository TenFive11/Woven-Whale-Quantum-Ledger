#!/usr/bin/env bash
# Run TLC on a harness module with a config from cfg/.
#   usage: formal/tlc/run.sh <module.tla> <cfg/path.cfg> [extra TLC args...]
#   e.g.   formal/tlc/run.sh MC_NoDecide.tla cfg/regimes/NoDecide_R1_m2.cfg
# Downloads tla2tools v1.7.4 (checksum-verified) into formal/tlc/.tools.
set -euo pipefail
readonly HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SPEC_DIR="$HERE/../woven_p2_corrected"
readonly JAR="$HERE/.tools/tla2tools.jar"
readonly JAR_URL="https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
readonly JAR_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

if (( $# < 2 )); then
  sed -n '2,5p' "${BASH_SOURCE[0]}" >&2
  exit 2
fi
module="$1"; cfg="$2"; shift 2
[[ -f "$HERE/$module" ]] || { echo "no module: $HERE/$module" >&2; exit 2; }
[[ -f "$HERE/$cfg" ]] || { echo "no config: $HERE/$cfg" >&2; exit 2; }

if [[ ! -f "$JAR" ]]; then
  mkdir -p "$(dirname "$JAR")"
  curl -fsSL -o "$JAR.tmp" "$JAR_URL"
  echo "$JAR_SHA256  $JAR.tmp" | sha256sum -c --quiet
  mv "$JAR.tmp" "$JAR"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$SPEC_DIR/WovenP2_Corrected.tla" "$HERE"/MC_*.tla "$work/"
cp "$HERE/$cfg" "$work/run.cfg"
cd "$work"
exec java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers auto \
  -config run.cfg -metadir "$work/states" "$@" "$module"
