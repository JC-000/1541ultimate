#!/bin/sh
# Builds sim_test.c against the current timer (expected: every profile PASS) and the first version (expected: FAIL), for both CPUs.
cd "$(dirname "$0")" || exit 2
out=${TMPDIR:-/tmp}/u64sim.$$; mkdir -p "$out"
st=0
for cpu in "u64ii 99200 499968 130 225" "u64 66200 333312 50 78"; do
  set -- $cpu
  for t in ../timer_itu.c timer_itu_v1.c; do
    for o in "" "-DSIM_OUTLIER=400"; do
      echo "== $1 $([ "$t" = ../timer_itu.c ] && echo NEW || echo "OLD (v1)")  ${o:-no outlier}  (outlier: every 400th low counter read 3x faster)"
      cc -O1 -DSIM_CPM=$2 -DU64_ITU_PERIOD=$3 -DSIM_COST_MS=$4 -DSIM_COST_IRQ=$5 $o -I.. sim_test.c $t -o "$out/sim" || exit 2
      "$out/sim" || { [ "$t" = ../timer_itu.c ] && st=1; }
    done
  done
done
rm -rf "$out"
exit $st
