#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# A patch that names a function the kernel does not have (klpw_fail): klp_enable_patch() fails while it looks the
# symbol up, before any transition, and insmod fails. With eBPF, klp-watch must report the enable and its error
# return and nothing else; in both modes it must not leave the patch reported as present. A miss means a patch
# that could never apply goes unseen, or is reported as applied.
. "$(dirname "$0")/lib.sh"
test_init
P=klpw_fail

watch_start
load_failing_lp $P
loop_until 10 lp_gone $P || fail "setup: $P still in sysfs after the failed enable"
reconcile after-failure
watch_stop
capture_kmsg
oracle enable-failed --patch $P --symbol klpw_lab_no_such_function
pass
