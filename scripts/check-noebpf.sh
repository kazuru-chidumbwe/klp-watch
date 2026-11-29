#!/bin/bash
# klp-watch agent with --no-ebpf: what it still sees. Fresh boot. Expected results fixed before the run.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$HERE/../target/release/klp-watch}
MODDIR=${MODDIR:?set MODDIR}
LP=/sys/kernel/livepatch
PARAM=/sys/module/test_klp_callbacks_busy/parameters/block_transition
O=/tmp/noebpf; sudo rm -rf $O; mkdir -p $O
pass=0; fail=0
wait_for() { local n=$(( $1 * 10 )); shift; until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }
settled() { [ "$(cat $LP/$1/transition 2>/dev/null)" = 0 ]; }
gone() { [ ! -e $LP/$1 ]; }
expect() { if grep -E -q "$2" "$3"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
expect_not() { if grep -E -q "$2" "$3"; then echo "FAIL $1"; fail=$((fail+1)); else echo "PASS $1"; pass=$((pass+1)); fi; }

echo "kernel $(uname -r), binary $($BIN --version)"
sudo sh -c "echo \$\$ > $O/pid; exec $BIN agent --no-ebpf --status-every 1 --stall-after 5 --stacks --textfile $O/kw.prom" > $O/stdout.txt 2>&1 &
sleep 3
sudo insmod $MODDIR/livepatch-sample.ko && wait_for 30 settled livepatch_sample
sleep 2
echo 0 | sudo tee $LP/livepatch_sample/enabled > /dev/null; wait_for 30 gone livepatch_sample; sleep 3
sudo rmmod livepatch_sample; sleep 3
sudo insmod $MODDIR/test_klp_callbacks_busy.ko block_transition=1
sudo insmod $MODDIR/test_klp_callbacks_demo.ko
sleep 9
echo 0 | sudo tee $PARAM > /dev/null
wait_for 30 settled test_klp_callbacks_demo; sleep 3
sudo kill -TERM "$(cat $O/pid)"; sleep 2
S=$O/stdout.txt
expect_not no-probe-lines             '"event":"probe"' $S
expect_not no-klp-kernel-events       '"event":"klp"' $S
expect     sysfs-events               '"event":"sysfs".*"patch":"livepatch_sample"' $S
expect     orphan-module-firing       '"code":"module-without-patch".*"state":"firing"' $S
expect     orphan-module-resolved     '"code":"module-without-patch".*"state":"resolved"' $S
expect     stalled-firing             '^<2>.*"code":"transition-stalled".*"state":"firing"' $S
expect     blocked-tasks-with-stack   '^<4>\{"event":"blocked".*"stack":\[' $S
expect     stalled-resolved           '"code":"transition-stalled".*"state":"resolved"' $S
expect     metric-ebpf-zero           '^klp_watch_agent_ebpf 0$' $O/kw.prom
expect_not no-ebpf-unavailable-alert  '"code":"ebpf-unavailable"' $S
echo "RESULT pass=$pass fail=$fail"
# release the selftest modules
echo 0 | sudo tee $LP/test_klp_callbacks_demo/enabled > /dev/null 2>&1; wait_for 30 gone test_klp_callbacks_demo
sudo rmmod test_klp_callbacks_demo test_klp_callbacks_busy 2>/dev/null
