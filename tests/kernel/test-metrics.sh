#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The agent's transition metrics in its textfile: a patch enabled and disabled, an enable that fails in a pre-patch
# callback, and a transition held, reversed and released. With eBPF each must be counted by target and result
# (patched/completed 1, unpatched/completed 2, patched/cancelled 1, patched/reversed 1, nothing forced or lost);
# without eBPF the held transition must be counted as ended after more than 1 s. While the transition is held the
# pending-task gauge must be above 0, and 0 once it ends. A miss means a dashboard or rule built on these metrics
# shows the wrong history.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
TF=$KLPW_WORK/metrics.prom
H=klp_watch_transition_duration_seconds

value() { local v; v=$(awk -v k="$1" '$1 == k {print $2}' "$TF"); echo "${v:-0}"; }
count() { value "${H}_count{target=\"$1\",result=\"$2\"}"; }
pending() { value klp_watch_transition_tasks_pending; }
pending_held() { [ "$(pending)" -gt 0 ] 2>/dev/null; }
counts() { grep "^${H}_count" "$TF" | tr '\n' ' '; }

noebpf=
[ "$KLPW_MODE" = noebpf ] && noebpf=--no-ebpf
"$KLPW_BIN" agent $noebpf --no-priority --no-state --status-every 1 --textfile "$TF" --poll-ms 100 \
	--blocked-after-ms 500 > "$KLPW_WORK/agent.jsonl" 2> "$KLPW_WORK/agent.stderr" &
WATCH_PID=$!
loop_until 10 grep -q '"event":"start"' "$KLPW_WORK/agent.jsonl" || fail "setup: the agent printed no start line"
loop_until 5 grep -q '^klp_watch_transition_tasks_pending ' "$TF" || fail "setup: no transition metrics in the textfile"

load_lp test_klp_livepatch
disable_lp test_klp_livepatch
unload_mod test_klp_livepatch
load_failing_lp $P pre_patch_ret=-19
load_mod $BUSY block_transition=1
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before it could be held"
loop_until 3 pending_held || fail "pending: the gauge stayed 0 while the transition was held"
# Without eBPF the agent times the patching phase from its own polls, so hold it well past the 1 s bucket the check
# below reads: disabling as soon as the gauge rose left it at 1.0-1.1 s, either side of that bucket.
sleep 2
disable_lp_nowait $P
sleep 1
set_param $BUSY block_transition 0
loop_until 60 lp_gone $P || fail "setup: $P not removed after the reversal"
sleep 2.5   # two status rounds, so the textfile holds the end
assert pending-cleared test "$(pending)" = 0

if [ "$KLPW_MODE" = ebpf ]; then
	for want in "patched completed 1" "unpatched completed 2" "patched cancelled 1" "patched reversed 1"; do
		set -- $want
		[ "$(count "$1" "$2")" = "$3" ] || fail "counts: $1/$2 is $(count "$1" "$2"), want $3 (all: $(counts))"
	done
	n=$(grep "^${H}_count" "$TF" | grep -c 'result="\(forced\|lost\|ended\)"')
	[ "$n" = 0 ] || fail "counts: forced, lost or ended where none happened (all: $(counts))"
else
	grep "^${H}_count" "$TF" | grep -v 'result="ended"' | grep -q . && fail "counts: a result other than ended without eBPF (all: $(counts))"
	long=$(( $(count patched ended) - $(value "${H}_bucket{target=\"patched\",result=\"ended\",le=\"1\"}") ))
	[ "$long" -ge 1 ] || fail "counts: no patched transition over 1 s counted as ended (all: $(counts))"
fi
# The histogram is cumulative: each bucket at most the next, +Inf equal to the count.
awk -v h="${H}_bucket" 'index($1, h "{") == 1 { k = $1; sub(/,le=.*/, "", k); if (k == pk && $2 < pv) bad = 1; pk = k; pv = $2 }
	END { exit bad }' "$TF" || fail "histogram: a bucket below the one before it"
for c in $(grep "^${H}_count" "$TF" | sed 's/^[^{]*{\([^}]*\)} \(.*\)$/\1=\2/'); do
	l=${c%=*}; v=${c##*=}
	[ "$(value "${H}_bucket{$l,le=\"+Inf\"}")" = "$v" ] || fail "histogram: +Inf bucket is not the count for {$l}"
done

kill -TERM "$WATCH_PID"; rc=0; wait "$WATCH_PID" || rc=$?; WATCH_PID=
[ "$rc" = 0 ] || fail "agent-exit: the agent exited $rc"
unload_mod $P
unload_mod $BUSY
pass
