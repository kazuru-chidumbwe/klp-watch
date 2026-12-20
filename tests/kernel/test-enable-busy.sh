#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# A second patch while a transition is held: the kernel runs one transition at a time, and __klp_enable_patch()
# returns -EBUSY before it logs anything, so the kernel's log keeps no line for the refused patch and insmod's error
# is the only other record. With eBPF, klp-watch must report the second patch's enable and its -EBUSY return and no
# new transition; in both modes the held transition must stay reported, the refused patch must not be left as
# present, and status must agree with sysfs. A miss means a patch an operator believes was queued never applied,
# and nothing says so.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
Q=test_klp_livepatch

load_mod $BUSY block_transition=1
watch_start
load_lp_nowait $P
# Premise: the transition is really held when the second patch arrives.
sleep 2
lp_in_transition $P || probe_skip "the transition completed before it could be held"
load_failing_lp $Q
cp "$KLPW_WORK/insmod-$Q.err" "$KLPW_WORK/insmod-busy.err"
loop_until 10 lp_gone $Q || fail "setup: $Q still in sysfs after the refused enable"
lp_in_transition $P || fail "setup: the held transition of $P ended with the refused enable"
reconcile held-after-busy
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
sleep 1
reconcile settled
watch_stop
capture_kmsg
oracle enable-busy --patch $Q --insmod-err "$KLPW_WORK/insmod-busy.err"
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
