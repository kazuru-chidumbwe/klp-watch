#!/bin/bash
# klp-watch agent acceptance test, inside a throwaway guest (the agent runs as root for eBPF). Expected alerts are
# fixed here before any run. Uses the kernel's sample and selftest modules in $MODDIR and the lab module klpw_fail
# (a live patch whose target function does not exist). The forced transition leaves test_klp_callbacks_demo
# unremovable until reboot: run once per boot, on a fresh boot.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$HERE/../target/release/klp-watch}
MODDIR=${MODDIR:?set MODDIR to the directory with livepatch-sample.ko, the selftest callback modules and klpw_fail.ko}
LP=/sys/kernel/livepatch
PARAM=/sys/module/test_klp_callbacks_busy/parameters/block_transition
O=/tmp/agent; sudo rm -rf $O; mkdir -p $O
pass=0; fail=0
wait_for() { local n=$(( $1 * 10 )); shift; until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }
settled() { [ "$(cat $LP/$1/transition 2>/dev/null)" = 0 ]; }
gone() { [ ! -e $LP/$1 ]; }
expect() {   # expect NAME REGEX FILE
  if grep -E -q "$2" "$3"; then echo "PASS $1"; pass=$((pass + 1)); else echo "FAIL $1 (no line matching $2)"; fail=$((fail + 1)); fi
}

echo "kernel $(uname -r), binary $($BIN --version)"
sudo sh -c "echo \$\$ > $O/pid; exec $BIN agent --status-every 1 --stall-after 5 --textfile $O/kw.prom --json-log $O/events.jsonl" \
  > $O/stdout.txt 2> $O/stderr.txt &
sleep 3

sudo insmod $MODDIR/livepatch-sample.ko && wait_for 30 settled livepatch_sample
sleep 2
# module left behind: before the forced transition, because on older kernels (5.15) forcing marks every loaded
# patch as forced and its module can no longer be unloaded
echo 0 | sudo tee $LP/livepatch_sample/enabled > /dev/null
wait_for 30 gone livepatch_sample
sleep 3
sudo rmmod livepatch_sample
sleep 3
sudo insmod $MODDIR/test_klp_callbacks_busy.ko block_transition=1
sudo insmod $MODDIR/test_klp_callbacks_demo.ko
sleep 9                                   # past --stall-after 5
echo 1 | sudo tee $LP/test_klp_callbacks_demo/force > /dev/null
wait_for 30 settled test_klp_callbacks_demo
sleep 3
sudo insmod $MODDIR/klpw_fail.ko 2> $O/insmod-fail.txt; echo "insmod klpw_fail rc=$?" >> $O/insmod-fail.txt
sleep 3
sudo kill -TERM "$(cat $O/pid)"; sleep 2
echo 0 | sudo tee $PARAM > /dev/null 2>&1

S=$O/stdout.txt
expect start-line                  '^<6>\{"event":"start"' $S
expect probes-attached             '^<7>\{"event":"probe","function":"klp_enable_patch".*"attached":true' $S
expect in-transition-notice        '^<5>\{"event":"alert".*"code":"in-transition".*"state":"firing"' $S
expect stalled-firing-critical     '^<2>\{"event":"alert".*"code":"transition-stalled".*"state":"firing"' $S
expect blocked-tasks-warning       '^<4>\{"event":"blocked"' $S
expect forced-event-warning        '^<4>\{"event":"alert".*"code":"transition-forced".*"state":"event"' $S
expect stalled-resolved-notice     '^<5>\{"event":"alert".*"code":"transition-stalled".*"state":"resolved"' $S
expect enable-failed-err-line      '^<3>\{"event":"klp","function":"klp_enable_patch".*"ret":-' $S
expect enable-failed-critical      '^<2>\{"event":"alert".*"code":"enable-failed".*"state":"event"' $S
expect orphan-module-firing        '^<4>\{"event":"alert".*"code":"module-without-patch".*"patch":"livepatch_sample".*"state":"firing"' $S
expect orphan-module-resolved      '^<5>\{"event":"alert".*"code":"module-without-patch".*"state":"resolved"' $S
expect stop-line                   '^<6>\{"event":"stop"' $S
expect metrics-enable-failures     '^klp_watch_enable_failures_total 1$' $O/kw.prom
expect metrics-forced              '^klp_watch_transitions_forced_total 1$' $O/kw.prom
expect metrics-ebpf                '^klp_watch_agent_ebpf 1$' $O/kw.prom
expect json-log-plain              '^\{"event":"alert".*"code":"enable-failed"' $O/events.jsonl
cat $O/insmod-fail.txt
echo "RESULT pass=$pass fail=$fail"
