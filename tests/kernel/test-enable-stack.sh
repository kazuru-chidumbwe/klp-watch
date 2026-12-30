#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# klp-watch must not read the stack of the thread that is enabling a patch. Its own return probe on klp_enable_patch
# is on that stack, and on Linux 5.17 to 6.x and RHEL 9's 5.14 the kernel warns (rethook_find_ret_addr) when the stack
# of such a thread is read while it runs. klpw_flap's enable sleeps and wakes for 0.4 s, so a check of the thread's
# state just before the read does not help. The JIT is hardened, as RHEL 9 does by default, so klp-watch reads every
# thread's stack for BPF trampolines at each change of a patch. A miss taints the host's kernel and panics one that
# runs with panic_on_warn. With release 0.4.6 this test fails on Ubuntu 24.04 and Rocky Linux 9.
. "$(dirname "$0")/lib.sh"
test_init
ebpf_only "without eBPF klp-watch has no return probe"
P=klpw_flap; N=15
HARDEN=$(cat /proc/sys/net/core/bpf_jit_harden)
trap 'echo "$HARDEN" > /proc/sys/net/core/bpf_jit_harden; cleanup' EXIT
echo 1 > /proc/sys/net/core/bpf_jit_harden
# The kernel warns once for each place in its code; let it warn again if an earlier test already set it off.
echo 1 > /sys/kernel/debug/clear_warn_once 2> /dev/null || true

watch_start
for _ in $(seq $N); do
	load_lp $P
	disable_lp $P
	unload_mod $P
done
watch_stop
capture_kmsg
# Premise: klp-watch saw the patch in transition, and so looked at the stacks, in most rounds.
seen=$(grep -c "\"patch\":\"$P\",\"present\":true,\"enabled\":\"[01]\",\"transition\":\"1\"" "$KLPW_WORK/watch.jsonl")
[ "$seen" -ge $N ] || fail "premise: the patch was seen in transition $seen times in $N rounds"
assert no-kernel-warning sh -c "! grep -q 'WARNING:\|rethook_find_ret_addr' '$KLPW_WORK/kmsg.txt'"
pass
