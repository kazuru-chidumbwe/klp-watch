#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# klpw-leaves: test_klp_callbacks_demo
#
# A forced transition: a busy task holds the patching transition, and the administrator forces it. klp-watch must
# report the force where the kernel logs it ("forcing remaining tasks"), see the transition end, and report the
# patch as gone once it is disabled. A miss means a patch applied by force, with a task that never switched, reads
# as an ordinary completed transition.
#
# Forcing leaves state behind on some kernels. Before Linux 5.18, klp_force_transition() marks every loaded patch
# as forced, and the kernel keeps a reference on a forced patch's module, so the module cannot be removed until
# reboot (mainline 2957308343fa narrowed the flag to the patches being removed). The test therefore runs only with
# --fresh-boot, as the last test of its boot, and may leave the patch's module loaded; the runner allows exactly the
# modules named on the klpw-leaves line above. Whether the kernel kept the module is printed as a note.
. "$(dirname "$0")/lib.sh"
test_init
needs_fresh_boot "a forced patch's module may stay loaded until reboot"
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy

load_mod $BUSY block_transition=1
watch_start
load_lp_nowait $P
# Premise: the transition is really held when it is forced.
sleep 2
lp_in_transition $P || probe_skip "the transition completed before it could be forced"
reconcile held
log "force $P"
echo 1 > "$LP/$P/force"
loop_until 30 lp_settled $P || fail "setup: $P did not settle after the force"
sleep 1
reconcile forced
set_param $BUSY block_transition 0
disable_lp $P
sleep 1
reconcile disabled
watch_stop
capture_kmsg
assert premise-forced grep -q "livepatch: forcing remaining tasks to the patched state" "$KLPW_WORK/kmsg.txt"
oracle transitions
unload_mod $BUSY
log "rmmod $P (allowed to fail: forced)"
if rmmod $P 2> "$KLPW_WORK/rmmod-forced.err"; then
	echo "# the kernel released $P after the force (the forced flag was not set on it)"
else
	echo "# the kernel kept $P after the force: $(tr -d '\n' < "$KLPW_WORK/rmmod-forced.err")"
fi
pass
