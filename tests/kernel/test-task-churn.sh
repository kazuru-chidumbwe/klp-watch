#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Tasks that exit while klp-watch reads them. A transition is held by the busy kworker while four loops start and
# end short-lived processes as fast as they can, so every scan of /proc meets threads that vanish between the
# listing and the read of their patch_state. klp-watch must still name the kernel's holder, report the release and
# exit 0, with nothing on stderr about a task it could not read. A miss means a busy host (builds, cron, shells)
# makes klp-watch fail or report tasks that are gone.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy

load_mod $BUSY block_transition=1
watch_start
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before it could be held"
PID0=$(awk '{print $5}' /proc/loadavg)   # the last pid the kernel handed out
CHURN=
for _ in 1 2 3 4; do
	# Each loop ends by itself after 60 s if the test stops early.
	timeout 60 sh -c 'while :; do /bin/true; done' &
	CHURN="$CHURN $!"
done
sleep 6
# Premise: the loops really made tasks come and go during the scans (read before they stop). A slow host, such as a
# shared CI runner, gets up to 45 s to start as many as a fast one does in 6 s.
for _ in $(seq 40); do
	PID1=$(awk '{print $5}' /proc/loadavg)
	[ $((PID1 - PID0)) -lt 1000 ] && [ "$PID1" -ge "$PID0" ] || break
	sleep 1
done
kill $CHURN 2> /dev/null; wait $CHURN 2> /dev/null
kill -0 "$WATCH_PID" 2> /dev/null || fail "alive: klp-watch exited while tasks came and went"
[ $((PID1 - PID0)) -ge 1000 ] || [ "$PID1" -lt "$PID0" ] ||
	fail "premise: only $((PID1 - PID0)) tasks were started in 45 s, too few to meet a vanishing one"
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
sleep 1
watch_stop
! grep -iE 'panick|No such process|No such file' "$KLPW_WORK/watch.stderr" ||
	fail "stderr: klp-watch complained about a vanished task: $(grep -iE 'panick|No such' "$KLPW_WORK/watch.stderr" | head -3)"
capture_kmsg
oracle transitions
oracle blocked --patch $P --function busymod_work_func
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
