#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Ring buffer pressure. klp-watch is stopped (SIGSTOP) while its programs run more often than its ring buffer can
# hold: a patch that cannot enable (klpw_fail) is loaded again and again, and each attempt runs the klp_enable_patch
# entry and return programs once. The kernel counts every program run (kernel.bpf_stats_enabled). Once klp-watch
# resumes and stops, every run must be either an event in its output or a drop in its stop record. A miss means
# lost events reported as none: an operator would read a partial record of a transition as the whole of it.
# klpw-timeout: 900
. "$(dirname "$0")/lib.sh"
test_init
ebpf_only "the ring buffer belongs to the eBPF programs"
# A failed klpw_fail insmod took 104 ms on the 5.15 guest (200 in 20.8 s) and runs two programs, so the
# 4681-record ring plus 300 needs about 260 s there; 600 s leaves room for slower kernels.
FILL_S=600
P=klpw_fail

bpf_stats_on
watch_start
read -r runs progs < <(prog_runs "$WATCH_PID")
ring=$(ringbuf_bytes "$WATCH_PID")
# Nine event programs, the two hold programs where the kernel has klp_check_and_switch_task, and with them the two
# switch programs where it also has klp_update_patch_state. The hold and switch programs run only inside a
# transition, which klpw_fail never starts, so every run counted here is an event program's.
want_progs=9
if grep -qw klp_check_and_switch_task /proc/kallsyms; then
	want_progs=11
	grep -qw klp_update_patch_state /proc/kallsyms && want_progs=13
fi
assert premise-programs [ "$progs" = "$want_progs" ]
assert premise-idle [ "$runs" = 0 ]
[ -n "$ring" ] || fail "premise-ring: no ring buffer map among klp-watch's file descriptors"
want=$(( ring / 56 + 300 ))

kill -STOP "$WATCH_PID"
log "klp-watch stopped; loading $P until its programs ran $want times"
end=$(( $(date +%s) + FILL_S )); n=0
while :; do
	if insmod "$(ko $P)" 2> /dev/null; then fail "setup: $P loaded, but was expected to fail"; fi
	n=$((n + 1))
	if [ $((n % 50)) = 0 ]; then
		read -r runs _ < <(prog_runs "$WATCH_PID")
		[ "$runs" -ge "$want" ] && break
		[ "$(date +%s)" -lt "$end" ] || { kill -CONT "$WATCH_PID"; probe_skip "$runs of $want runs in ${FILL_S} s"; }
	fi
done
read -r runs _ < <(prog_runs "$WATCH_PID")
log "klp-watch resumed after $n loads, $runs program runs"
kill -CONT "$WATCH_PID"
# Wait until klp-watch has read what the ring holds: its event count stops growing.
last=-1
until c=$(grep -c '"event":"klp"' "$KLPW_WORK/watch.jsonl"); [ "$c" = "$last" ]; do last=$c; sleep 1; done
watch_stop
oracle ring --runs "$runs" --ring-bytes "$ring"
pass
