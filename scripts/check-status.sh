#!/bin/bash
# klp-watch status acceptance test, run inside a throwaway guest as the unprivileged user (sudo only to load and
# unload modules). Expected exit codes are fixed here before any run. Uses the kernel's own sample and selftest
# modules in $MODDIR. Prints PASS or FAIL per step and a final count.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$HERE/../target/release/klp-watch}
MODDIR=${MODDIR:?set MODDIR to the directory with livepatch-sample.ko, the selftest callback modules and klpw_fail.ko}
LP=/sys/kernel/livepatch
PARAM=/sys/module/test_klp_callbacks_busy/parameters/block_transition
ST=/tmp/kw-state.json
pass=0; fail=0
rm -f $ST /tmp/kw.prom

step() {   # step NAME EXPECTED_RC CMD...
  local name=$1 exp=$2; shift 2
  local out rc
  out=$("$@" 2>&1); rc=$?
  echo "== $name: rc=$rc expected=$exp"
  echo "$out"
  if [ "$rc" = "$exp" ]; then echo "PASS $name"; pass=$((pass + 1)); else echo "FAIL $name"; fail=$((fail + 1)); fi
}
wait_for() { local n=$(( $1 * 10 )); shift; until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }
settled() { [ "$(cat $LP/$1/transition 2>/dev/null)" = 0 ]; }
gone() { [ ! -e $LP/$1 ]; }

echo "kernel $(uname -r), user $(id -un), binary $($BIN --version)"
step baseline-no-patches 0 $BIN status --no-state

sudo insmod $MODDIR/livepatch-sample.ko && wait_for 30 settled livepatch_sample
step sample-settled 0 $BIN status --no-state --nagios

sudo insmod $MODDIR/test_klp_callbacks_busy.ko block_transition=1
sudo insmod $MODDIR/test_klp_callbacks_demo.ko
sleep 2
step transition-warning 1 $BIN status --state $ST --stall-after 5
sleep 6
step transition-critical 2 $BIN status --state $ST --stall-after 5 --textfile /tmp/kw.prom
echo "-- textfile"; cat /tmp/kw.prom
step transition-json 2 $BIN status --json --state $ST --stall-after 5

echo 0 | sudo tee $PARAM > /dev/null
wait_for 30 settled test_klp_callbacks_demo
step released-ok 0 $BIN status --state $ST --stall-after 5 --nagios
echo "-- state after release: $(cat $ST)"

echo 0 | sudo tee $LP/livepatch_sample/enabled > /dev/null
wait_for 30 gone livepatch_sample
step disabled-module-left 1 $BIN status --no-state --nagios

# clean up
echo 0 | sudo tee $LP/test_klp_callbacks_demo/enabled > /dev/null 2>&1
wait_for 30 gone test_klp_callbacks_demo
for m in test_klp_callbacks_demo test_klp_callbacks_busy livepatch_sample; do sudo rmmod $m 2>/dev/null; done
step after-cleanup 0 $BIN status --no-state --nagios

echo "RESULT pass=$pass fail=$fail"
