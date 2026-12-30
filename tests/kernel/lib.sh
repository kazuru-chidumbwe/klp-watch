# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The only API a kernel test may use. Sourced by every tests/kernel/test-*.sh; run-tests.sh sets:
#
#   KLPW_BIN    the klp-watch binary under test
#   KLPW_MODS   directory with the kernel's livepatch test modules (modules.sh)
#   KLPW_MODE   ebpf or noebpf: how klp-watch watches in this run
#   KLPW_WORK   this test's work directory (kept on failure)
#   KLPW_FRESH_BOOT  1 when tests that leave state until reboot may run
#
# A test is: test_init, declarations (ebpf_only, needs_fresh_boot, ...), watch_start, kernel steps, watch_stop,
# premise assertions, then the result assertions, then pass. Every assertion that fails ends the test with
# "not ok" and the assertion's id, so a watched failure can say which check caught it.

set -u
export LC_ALL=C
# No bytecode next to the oracle: a test run must leave the tree it ran from unchanged.
export PYTHONDONTWRITEBYTECODE=1

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LP=/sys/kernel/livepatch
test_name=$(basename "$0" .sh)
KLPW_TEST_REPORTED=
KLPW_TEST_FAILED=
WATCH_PID=

# ---- outcomes (TAP lines; run-tests.sh classifies the line, not the exit status) ----

pass()  { KLPW_TEST_REPORTED=1; echo "ok - $test_name${1:+: $1}"; exit 0; }
fail()  { KLPW_TEST_FAILED=1; echo "not ok - $test_name: $*"; exit 1; }

# declared_skip: the test said in advance it does not apply here. Expected indefinitely.
declared_skip() { KLPW_TEST_REPORTED=1; echo "ok - $test_name # SKIP (declared) $*"; exit 0; }
# probe_skip: what the test needs did not happen this time (a transition finished before it could be held, a
# kernel line is absent). Weaker: one that becomes permanent is a test that has stopped testing anything.
probe_skip()    { KLPW_TEST_REPORTED=1; echo "ok - $test_name # SKIP (probe) $*"; exit 0; }
# A known failure is reported, never commented out; one that starts passing fails the run until the marker is
# removed by hand.
xfail() { KLPW_TEST_REPORTED=1; echo "not ok - $test_name${1:+: $1} # TODO known failure"; exit 0; }
xpass() { KLPW_TEST_FAILED=1; echo "ok - $test_name${1:+: $1} # TODO expected failure, but passed"; exit 1; }

# ---- declarations ----

ebpf_only()   { [ "$KLPW_MODE" = ebpf ]   || declared_skip "needs eBPF: ${1:-}"; }
noebpf_only() { [ "$KLPW_MODE" = noebpf ] || declared_skip "polling mode only: ${1:-}"; }
# Forcing a transition (before Linux 5.18) or raising lockdown leaves state that only a reboot clears.
needs_fresh_boot() { [ "${KLPW_FRESH_BOOT:-0}" = 1 ] || declared_skip "leaves state until reboot: ${1:-}"; }
# needs_kernel MAJOR MINOR
needs_kernel() {
	local r; r=$(uname -r); local ma=${r%%.*} rest=${r#*.}; local mi=${rest%%[.-]*}
	{ [ "$ma" -gt "$1" ] || { [ "$ma" = "$1" ] && [ "$mi" -ge "$2" ]; }; } ||
		declared_skip "needs Linux $1.$2 or later"
}

# ---- waiting ----

# loop_until SECONDS CMD...: true once CMD succeeds, false after SECONDS.
loop_until() {
	local n=$(( $1 * 10 )); shift
	until "$@"; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done
}
lp_present()  { [ -d "$LP/$1" ]; }
lp_gone()     { [ ! -e "$LP/$1" ]; }
lp_settled()  { [ "$(cat "$LP/$1/transition" 2>/dev/null)" = 0 ]; }
lp_in_transition() { [ "$(cat "$LP/$1/transition" 2>/dev/null)" = 1 ]; }
mod_loaded()  { [ -d "/sys/module/$1" ]; }
mod_gone()    { [ ! -e "/sys/module/$1" ]; }
mod_unreferenced() { [ "$(cat "/sys/module/$1/refcnt" 2>/dev/null)" = 0 ]; }
mod_coming()  { [ "$(cat "/sys/module/$1/initstate" 2>/dev/null)" = coming ]; }

# ---- the kernel's own record ----

# mark: write a unique line into the kernel log and remember it; it is also a clock calibration point (the
# oracle reads CLOCK_MONOTONIC around the write). capture_kmsg writes a second point and keeps every record
# after the first mark.
mark() {
	MARK="klpw-test: $test_name start $(date +%s%N) $$"
	python3 "$HERE/oracle.py" mark --text "$MARK" --clock "$KLPW_WORK/clock.txt" ||
		fail "canary: the kernel log did not show the mark (buffer overrun or no /dev/kmsg)"
}
capture_kmsg() {
	python3 "$HERE/oracle.py" mark --text "klpw-test: $test_name end $(date +%s%N) $$" --clock "$KLPW_WORK/clock.txt" ||
		fail "canary: the kernel log did not show the end mark"
	python3 "$HERE/oracle.py" kmsg-dump --after "$MARK" > "$KLPW_WORK/kmsg.txt"
}
# A line of the test's own in the kernel log, so the steps read in order next to the kernel's lines.
log() { echo "klpw-test: $*" > /dev/kmsg; }

# ---- kernel steps (each logged, each waited for) ----

ko() { echo "$KLPW_MODS/$1.ko"; }
load_mod() {  # load_mod MOD [params]: a module that is not a live patch
	local m=$1; shift; log "insmod $m $*"
	insmod "$(ko "$m")" "$@" || fail "setup: insmod $m failed"
	loop_until 10 mod_loaded "$m" || fail "setup: $m not in /sys/module"
}
load_lp_nowait() {  # load_lp_nowait MOD [params]
	local m=$1; shift; log "insmod $m $*"
	insmod "$(ko "$m")" "$@" || fail "setup: insmod $m failed"
	loop_until 10 lp_present "$m" || fail "setup: $m not in $LP"
}
load_lp() { load_lp_nowait "$@"; loop_until 60 lp_settled "$1" || fail "setup: $1 did not settle"; }
# load_failing_lp MOD [params]: insmod must fail (the patch must not enable)
load_failing_lp() {
	local m=$1; shift; log "insmod $m $* (expected to fail)"
	if insmod "$(ko "$m")" "$@" 2> "$KLPW_WORK/insmod-$m.err"; then fail "setup: $m loaded, but was expected to fail"; fi
}
disable_lp_nowait() { log "disable $1"; echo 0 > "$LP/$1/enabled"; }
disable_lp() { disable_lp_nowait "$1"; loop_until 60 lp_gone "$1" || fail "setup: $1 not removed from $LP"; }
unload_mod() {
	log "rmmod $1"
	loop_until 30 mod_unreferenced "$1" || fail "setup: $1 still referenced"
	rmmod "$1" || fail "setup: rmmod $1 failed"
	loop_until 10 mod_gone "$1" || fail "setup: $1 still in /sys/module"
}
set_param() { log "set $1.$2=$3"; echo "$3" > "/sys/module/$1/parameters/$2"; }

# ---- the kernel's view of klp-watch's probes and programs ----

KPROBES_LIST=/sys/kernel/debug/kprobes/list
# klp_kprobes: the kernel's registered kprobes on live patch functions, one "TYPE FUNCTION+OFFSET [FLAGS]" line each
# (TYPE k for an entry probe, r for a return probe; FLAGS such as [FTRACE], [DISABLED], [GONE]), sorted. The offset
# is kept: the oracle checks it against entry_endbr.
klp_kprobes() {
	awk '$3 ~ /^klp_/ {x = ""; for (i = 4; i <= NF; i++) x = x " " $i; print $2 " " $3 x}' "$KPROBES_LIST" | sort
}
# entry_endbr FUNC...: prints each FUNC whose first four bytes in the running kernel pass the kernel's is_endbr():
# ENDBR64 (f3 0f 1e fa), ENDBR32 (f3 0f 1e fb), or the no-op the kernel writes over an ENDBR that no indirect call
# needs (66 0f 1f 00 before Linux 6.18, 0f 1f 40 d6 from 6.18). For such a function x86 arch_adjust_kprobe_addr,
# which reads the same live bytes, puts an entry probe after them, at +0x4; for any other function at +0x0.
# Returns 2 when the kernel's code cannot be read.
entry_endbr() {
	command -v objdump > /dev/null && [ -r /proc/kcore ] || return 2
	local f a b
	for f in "$@"; do
		a=$(awk -v f="$f" '$3 == f {print $1; exit}' /proc/kallsyms)
		[ -n "$a" ] && [ "$a" != 0000000000000000 ] || return 2
		b=$(objdump -d /proc/kcore --start-address="0x$a" --stop-address="$(printf '0x%x' $((0x$a + 16)))" 2>/dev/null |
			awk -F '\t' '/^ *[0-9a-f]+:\t/ {gsub(/ /, "", $2); printf "%s", $2}' | cut -c1-8)
		[ ${#b} = 8 ] || return 2
		case $b in f30f1efa | f30f1efb | 660f1f00 | 0f1f40d6) echo "$f" ;; esac
	done
}
# bpf_stats_on: have the kernel count every eBPF program run (kernel.bpf_stats_enabled); cleanup restores it.
bpf_stats_on() {
	[ -f "$KLPW_WORK/bpf_stats.saved" ] || cat /proc/sys/kernel/bpf_stats_enabled > "$KLPW_WORK/bpf_stats.saved"
	echo 1 > /proc/sys/kernel/bpf_stats_enabled || fail "setup: cannot set kernel.bpf_stats_enabled"
}
# prog_runs PID: "RUNS PROGRAMS": the kernel's count of runs of PID's eBPF programs (run_cnt summed over its
# program file descriptors) and how many programs it holds.
prog_runs() {
	local fd
	for fd in /proc/"$1"/fd/*; do
		case $(readlink "$fd") in anon_inode:bpf-prog*) cat /proc/"$1"/fdinfo/"${fd##*/}" ;; esac
	done | awk '/^run_cnt:/ {s += $2} /^prog_type:/ {n++} END {print s + 0, n + 0}'
}
# ringbuf_bytes PID: the size of PID's eBPF ring buffer (max_entries of its map of type 27, BPF_MAP_TYPE_RINGBUF).
ringbuf_bytes() {
	local fd
	for fd in /proc/"$1"/fd/*; do
		case $(readlink "$fd") in anon_inode:bpf-map*) cat /proc/"$1"/fdinfo/"${fd##*/}"; echo ;; esac
	done | awk '/^map_type:/ {t = $2} /^max_entries:/ {if (t == 27) print $2} /^$/ {t = ""}'
}

# ---- klp-watch under test ----

# watch_start [extra args]: run klp-watch in this run's mode, its JSON lines into $KLPW_WORK/watch.jsonl, and
# wait for its first line. eBPF: the trace (`klp-watch`); polling: `klp-watch agent --no-ebpf`.
watch_start() {
	local out=$KLPW_WORK/watch.jsonl
	if [ "$KLPW_MODE" = ebpf ]; then
		"$KLPW_BIN" --poll-ms 100 --blocked-after-ms 500 "$@" > "$out" 2> "$KLPW_WORK/watch.stderr" &
	else
		"$KLPW_BIN" agent --no-ebpf --no-priority --status-every 1 --poll-ms 100 --blocked-after-ms 500 \
			--state "$KLPW_WORK/agent-state.json" "$@" \
			> "$out" 2> "$KLPW_WORK/watch.stderr" &
	fi
	WATCH_PID=$!
	loop_until 10 grep -q '"event":"start"' "$out" || fail "setup: klp-watch printed no start line"
	# The probes are attached before the start line; the first sysfs reading follows it.
	sleep 0.3
	# What the kernel logged before this line klp-watch may not have seen (oracle.py, check_holds).
	log "klp-watch is watching"
}
# watch_stop: SIGTERM and wait; klp-watch must exit 0 and end with its stop line.
watch_stop() {
	[ -n "$WATCH_PID" ] || return 0
	sleep 0.5   # one poll interval after the last step, so a polling run sees the final state
	kill -TERM "$WATCH_PID"; local rc=0; wait "$WATCH_PID" || rc=$?
	WATCH_PID=
	[ "$rc" = 0 ] || fail "watch-exit: klp-watch exited $rc ($(tail -c 300 "$KLPW_WORK/watch.stderr"))"
	tail -n1 "$KLPW_WORK/watch.jsonl" | grep -q '"event":"stop"' || fail "watch-exit: last line is not the stop record"
}
# watch_saw PATCH: wait, at most 5 s, until klp-watch has reported PATCH present in sysfs. Call it before changing
# a patch the test has just loaded: polling sees only states that last longer than one poll interval (100 ms),
# and on 7.0 a test patch finished its transition in about 1.6 ms and was in sysfs for about 24 ms before the next
# insmod replaced it. A klp-watch that never reports the patch fails here, at the oracle's own check name.
watch_saw() {
	loop_until 5 grep -q "\"event\":\"sysfs\".*\"patch\":\"$1\",\"present\":true" "$KLPW_WORK/watch.jsonl" ||
		fail "sysfs-seen: klp-watch did not report $1 present within 5 s of its load"
}

# ---- checks ----

# oracle CHECK [args]: run one oracle check over the captured kernel log and klp-watch output.
oracle() {
	local out
	out=$(python3 "$HERE/oracle.py" "$1" --mode "$KLPW_MODE" --kmsg "$KLPW_WORK/kmsg.txt" \
		--watch "$KLPW_WORK/watch.jsonl" --clock "$KLPW_WORK/clock.txt" "${@:2}" 2>&1) || fail "$out"
	[ -z "$out" ] || echo "# $out" | tr '\n' ' ' | sed 's/ $/\n/'
}

# reconcile: `klp-watch status --json` agrees with sysfs, read here directly, for every patch.
reconcile() {
	local tag=$1 sj=$KLPW_WORK/status-$1.json
	"$KLPW_BIN" status --json --no-state > "$sj" || true
	python3 "$HERE/oracle.py" reconcile --status "$sj" > "$KLPW_WORK/reconcile-$tag.txt" 2>&1 ||
		fail "reconcile-$tag: $(cat "$KLPW_WORK/reconcile-$tag.txt")"
}

# oracle_try CHECK [args]: like oracle, but prints the verdict and returns its status instead of failing.
oracle_try() {
	python3 "$HERE/oracle.py" "$1" --mode "$KLPW_MODE" --kmsg "$KLPW_WORK/kmsg.txt" \
		--watch "$KLPW_WORK/watch.jsonl" --clock "$KLPW_WORK/clock.txt" "${@:2}" 2>&1
}

# inlined_into CALLEE CALLER: 0 when the running kernel's CALLER has no call or jump to CALLEE, so CALLEE's body
# is inlined there and a kprobe on CALLEE cannot see those calls; 1 when it calls CALLEE; 2 when the kernel's code
# cannot be read (no objdump, no /proc/kcore). Read from the kernel's own machine code, not assumed per version.
inlined_into() {
	command -v objdump > /dev/null && [ -r /proc/kcore ] || return 2
	local callee caller end dis
	callee=$(awk -v f="$1" '$3 == f {print $1; exit}' /proc/kallsyms)
	caller=$(awk -v f="$2" '$3 == f {print $1; exit}' /proc/kallsyms)
	[ -n "$callee" ] && [ -n "$caller" ] || return 2
	end=$(sort /proc/kallsyms | awk -v a="$caller" 'f && $1 != a {print $1; exit} $1 == a {f = 1}')
	dis=$(objdump -d /proc/kcore --start-address="0x$caller" --stop-address="0x$end" 2>/dev/null)
	[ "$(echo "$dis" | grep -c ':')" -gt 3 ] || return 2
	# objdump prints the 64-bit forms as callq/jmpq on older binutils (Rocky 9: a tail jump "jmpq 0x..." to CALLEE)
	# and as call/jmp on newer ones; both mean CALLEE runs out of line.
	if echo "$dis" | grep -qiE "(call|jmp)q?[[:space:]]+0x0*$callee\\b"; then return 1; fi
	return 0
}

assert() {  # assert ID CMD...: CMD must succeed
	local id=$1; shift
	"$@" || fail "$id"
}

# ---- set-up and clean-up ----

cleanup() {
	local rc=$?
	# A stopped klp-watch (test-ring-pressure) must be resumed before it can act on SIGTERM.
	[ -n "$WATCH_PID" ] && kill -CONT "$WATCH_PID" 2>/dev/null
	[ -n "$WATCH_PID" ] && kill -TERM "$WATCH_PID" 2>/dev/null && wait "$WATCH_PID" 2>/dev/null
	[ -f "$KLPW_WORK/bpf_stats.saved" ] && cat "$KLPW_WORK/bpf_stats.saved" > /proc/sys/kernel/bpf_stats_enabled
	# Release a held transition, disable and remove what the test loaded, in reverse order.
	[ -w /sys/module/test_klp_callbacks_busy/parameters/block_transition ] &&
		echo 0 > /sys/module/test_klp_callbacks_busy/parameters/block_transition
	local p
	for p in "$LP"/*; do
		[ -e "$p" ] || continue
		loop_until 30 lp_settled "$(basename "$p")"
		echo 0 > "$p/enabled" 2>/dev/null
		loop_until 30 lp_gone "$(basename "$p")"
	done
	local m
	for m in $(lsmod | awk '$1 ~ /^(test_klp|klpw_)/ {print $1}'); do rmmod "$m" 2>/dev/null; done
	if [ -z "$KLPW_TEST_REPORTED$KLPW_TEST_FAILED" ]; then
		# Ended without a result line: an undeclared exit counts as a failure.
		echo "not ok - $test_name: ended without a result (exit $rc)"
		exit 1
	fi
	[ -n "$KLPW_TEST_FAILED" ] && exit 1
	exit 0
}

test_init() {
	[ "$(id -u)" = 0 ] || { echo "not ok - $test_name: must run as root"; exit 1; }
	mkdir -p "$KLPW_WORK"
	trap cleanup EXIT
	trap 'exit 1' INT TERM
	mark
}
