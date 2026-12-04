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
# Which probed functions start with ENDBR64 or its sealed form, read from the running kernel: there the kernel puts
# the entry probe at +0x4, everywhere else at +0x0. Polling mode attaches no kprobes, so it has nothing to read.
if [ "$KLPW_MODE" = ebpf ]; then
	entry_endbr $(python3 "$HERE/oracle.py" probe-functions) > "$KLPW_WORK/endbr.txt" ||
		fail "setup: cannot read the kernel's code (objdump, /proc/kcore)"
else
	: > "$KLPW_WORK/endbr.txt"
fi
klp_kprobes > "$KLPW_WORK/kprobes-before.txt"
watch_start
klp_kprobes > "$KLPW_WORK/kprobes-during.txt"
watch_stop
klp_kprobes > "$KLPW_WORK/kprobes-after.txt"
capture_kmsg
oracle probes --kprobes-before "$KLPW_WORK/kprobes-before.txt" --kprobes-during "$KLPW_WORK/kprobes-during.txt" \
	--kprobes-after "$KLPW_WORK/kprobes-after.txt" --endbr "$KLPW_WORK/endbr.txt"
pass
