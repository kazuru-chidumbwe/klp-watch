#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Atomic replace: a cumulative patch (test_klp_atomic_replace replace=1) takes over from an earlier one, which
# the kernel removes without a transition of its own. klp-watch must see the new patch's transition and the old
# patch leave sysfs. A miss means a replaced patch is still reported as active.
. "$(dirname "$0")/lib.sh"
test_init
OLD=test_klp_livepatch
NEW=test_klp_atomic_replace

watch_start
load_lp $OLD
watch_saw $OLD
load_lp $NEW replace=1
loop_until 30 lp_gone $OLD || fail "setup: $OLD still in sysfs after the replace"
# Premise: the new patch runs and the old one no longer does.
assert premise-new grep -q "^$NEW: this has been live patched" /proc/meminfo
assert premise-old-gone sh -c "! grep -q 'this has been live patched' /proc/cmdline"
reconcile replaced
disable_lp $NEW
watch_stop
capture_kmsg
oracle transitions
unload_mod $NEW
unload_mod $OLD
pass
