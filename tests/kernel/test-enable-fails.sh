#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# A patch that fails to enable: its pre-patch callback returns -ENODEV, so the kernel cancels the transition
# and insmod fails. With eBPF, klp-watch must report the failed enable with a negative return where the kernel
# logs "failed to enable patch"; in both modes it must not report the patch as present. A miss means a patch
# that never applied is reported as applied, or its failure goes unseen.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo

watch_start
load_failing_lp $P pre_patch_ret=-19
loop_until 10 lp_gone $P || fail "setup: $P still in sysfs after the failed enable"
reconcile after-failure
watch_stop
capture_kmsg
# Premise: the kernel itself logged the failure.
assert premise-failed grep -q "livepatch: failed to enable patch '$P'" "$KLPW_WORK/kmsg.txt"
oracle transitions
pass
