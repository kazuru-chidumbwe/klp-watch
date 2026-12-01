#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# A patching transition reversed half way: the patch is disabled while a busy task still holds the transition,
# so the kernel turns it into an unpatching transition. klp-watch must report the reversal where the kernel
# logs it, and end with the patch gone. A miss means a reverted patch is reported as applied.
#
# Known gap: klp_reverse_transition() starts the reversed transition by calling klp_start_transition(). Where
# the compiler inlines that call (Ubuntu's 7.0.0-44-generic does: klp_reverse_transition has no call to it, and
# the "starting ... transition" printk sits in klp_reverse_transition.cold), a kprobe on klp_start_transition
# never fires for it, so klp-watch misses that one step. The test reads the running kernel's code: where the
# call is inlined it expects exactly that miss (xfail) and fails on anything else; where it is a real call, the
# test must pass. Kernel tracepoints for live patch transitions would close the gap.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy

inlined=no
if [ "$KLPW_MODE" = ebpf ]; then
	inlined_into klp_start_transition klp_reverse_transition; case $? in 0) inlined=yes ;; 2) inlined=unknown ;; esac
fi

load_mod $BUSY block_transition=1
watch_start
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before it could be reversed"
disable_lp_nowait $P
sleep 1
set_param $BUSY block_transition 0
loop_until 60 lp_gone $P || fail "setup: $P not removed after the reversal"
reconcile removed
watch_stop
capture_kmsg
# Premise: the kernel itself logged the reversal and the start of the reversed transition.
assert premise-reversed grep -q "livepatch: '$P': reversing transition from patching" "$KLPW_WORK/kmsg.txt"
unload_mod $P
unload_mod $BUSY
if [ "$inlined" = yes ]; then
	if verdict=$(oracle_try transitions); then
		xpass "klp_start_transition is inlined into klp_reverse_transition, yet its start was seen"
	fi
	# Exactly one missing step, a klp_start_transition, and the kernel started exactly one unpatching transition
	# (the reversed one): anything else is a real failure.
	known="^missing: kernel steps with no event: \[\([0-9]+, \('klp_start_transition', None\)\)\]$"
	if [[ $verdict =~ $known ]] &&
		[ "$(grep -c "starting unpatching transition" "$KLPW_WORK/kmsg.txt")" = 1 ]; then
		xfail "kprobes cannot see klp_start_transition inlined into klp_reverse_transition on this kernel"
	fi
	fail "$verdict"
fi
[ "$inlined" = unknown ] && echo "# the kernel's code could not be read; expecting the call to be seen"
oracle transitions
pass
