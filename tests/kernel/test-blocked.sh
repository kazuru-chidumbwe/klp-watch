#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# A transition held open by a busy kworker (test_klp_callbacks_busy sleeps inside the function the patch
# changes). klp-watch must name the task the kernel itself keeps finding on that function, report the release,
# and see the transition complete. Each named task must carry why it holds the transition: with eBPF, the kernel's own
# reason, which must match the kernel's log (sleeping on busymod_work_func); without it, a reason inferred from
# /proc. A miss means an operator cannot tell why a patch is stuck.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy

load_mod $BUSY block_transition=1
watch_start
load_lp_nowait $P
# Premise: the transition is really held, for longer than klp-watch waits before reporting (500 ms).
sleep 2
lp_in_transition $P || probe_skip "the transition completed before it could be held"
reconcile held
sleep 2
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
sleep 1
reconcile settled
watch_stop
capture_kmsg
oracle transitions
oracle blocked --patch $P --function busymod_work_func
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
