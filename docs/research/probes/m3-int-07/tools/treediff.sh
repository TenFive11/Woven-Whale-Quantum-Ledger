#!/usr/bin/env bash
# The feature tree policy.rs compares, as a set, against expected_features.txt (a) as recorded and
# (b) with only "curve25519-dalek v5.0.0" renamed to v5.1.0 in memory (the file is not edited).
set -o pipefail
k=$(pwd)
cargo tree --locked -e features -p woven-witness --prefix none | sed -e 's/[[:space:]]*$//' -e "s#($k/#(<kernel>/#" | grep -v '^$' | sort -u > /tmp/m3int07.actual
sed -e 's/[[:space:]]*$//' expected_features.txt | grep -v '^$' | sort -u > /tmp/m3int07.expected
echo "lines: actual $(wc -l < /tmp/m3int07.actual), expected $(wc -l < /tmp/m3int07.expected)"
echo "## (a) diff expected actual"; diff /tmp/m3int07.expected /tmp/m3int07.actual; echo "(diff exit $?)"
echo "## (b) expected with curve25519-dalek v5.0.0 -> v5.1.0 only"
sed 's/^curve25519-dalek v5\.0\.0/curve25519-dalek v5.1.0/' /tmp/m3int07.expected | sort -u | diff - /tmp/m3int07.actual && echo "IDENTICAL: only the version string differs"
rc=$?; rm -f /tmp/m3int07.actual /tmp/m3int07.expected; exit $rc
