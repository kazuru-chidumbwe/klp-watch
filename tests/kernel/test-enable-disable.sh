#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Enable and disable one patch (the kernel's test_klp_livepatch, which changes /proc/cmdline). Every step the
# kernel logs must have its event, in order, close in time, and klp-watch's last view of sysfs must be what
# sysfs holds. A miss here means an operator is told a patch is (or is not) applied when the kernel says
# otherwise.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_livepatch

watch_start
load_lp $P
watch_saw $P
# Premise: the patch really runs.
assert premise-patched grep -q "^$P: this has been live patched" /proc/cmdline
reconcile enabled
disable_lp $P
assert premise-unpatched sh -c "! grep -q 'this has been live patched' /proc/cmdline"
unload_mod $P
reconcile removed
watch_stop
capture_kmsg
oracle transitions
pass
