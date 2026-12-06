#!/usr/bin/env bash
S=/tmp/claude-0/-home-user-Woven-Whale-Quantum-Ledger/e80a8380-de05-50fa-997b-210e5e11ede7/scratchpad/m3int07
WT=/var/tmp/m3-int-07-wt; V=$WT/verification
W=$WT/kernel/target/release/woven-witness; BW=$WT/kernel/target/barriers/release/woven-witness
for py in python3:py313 python3.12:py312; do
  exe=${py%%:*}; tag=${py##*:}
  for s in test_witness_m2_frozen.py witness_m2/test_history.py test_witness_m2.py test_witness_m2_wire.py test_witness_m2_crash.py test_witness_m2_interop.py; do
    n=$(basename $s .py)
    $S/run.sh wt_suite_$n.$tag $(mktemp -d $S/run.XXXXXX) env WOVEN_WITNESS_BIN=$W WOVEN_WITNESS_BARRIER_BIN=$BW nice -n 19 $exe -I -W error::ResourceWarning $V/$s -v
  done
done
echo M2-DONE
