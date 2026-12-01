#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# klp-watch started (or restarted) while a transition is already held: it must read the state from sysfs at
# once, name the task holding the transition, and see it complete. A miss means an agent restarted during an
# incident is blind to it.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy

load_mod $BUSY block_transition=1
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before klp-watch started"
watch_start
# Premise: klp-watch's first view already shows the transition.
assert first-view-in-transition grep -q "\"event\":\"sysfs\",.*\"patch\":\"$P\",\"present\":true,.*\"transition\":\"1\"" \
	"$KLPW_WORK/watch.jsonl"
sleep 2
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
sleep 1
reconcile settled
watch_stop
capture_kmsg
oracle blocked --patch $P --function busymod_work_func
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
