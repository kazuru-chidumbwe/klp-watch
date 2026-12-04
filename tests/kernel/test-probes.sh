#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The probes, as the kernel sees them. With eBPF, the kernel's own list of kprobes must hold exactly the probes
# klp-watch says it attached (one per live patch function, a return probe on klp_enable_patch), none of them
# disabled or gone; in polling mode it must hold none. Once klp-watch stops, none may be left. A miss means a step
# that is never reported while klp-watch says it is watching, or probes left behind in a production kernel.
. "$(dirname "$0")/lib.sh"
test_init

[ -r "$KPROBES_LIST" ] || fail "setup: cannot read $KPROBES_LIST (debugfs)"
klp_kprobes > "$KLPW_WORK/kprobes-before.txt"
watch_start
klp_kprobes > "$KLPW_WORK/kprobes-during.txt"
watch_stop
klp_kprobes > "$KLPW_WORK/kprobes-after.txt"
capture_kmsg
oracle probes --kprobes-before "$KLPW_WORK/kprobes-before.txt" --kprobes-during "$KLPW_WORK/kprobes-during.txt" \
	--kprobes-after "$KLPW_WORK/kprobes-after.txt"
pass
