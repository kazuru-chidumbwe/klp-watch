#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The agent's transition metrics in its textfile: a patch enabled and disabled, an enable that fails in a pre-patch
# callback, and a transition held, reversed and released. With eBPF each must be counted by target and result
# (patched/completed 1, unpatched/completed 2, patched/cancelled 1, patched/reversed 1, nothing forced or lost);
# without eBPF the held transition must be counted as ended after more than 1 s. While the transition is held the
# pending-task gauge must be above 0, and 0 once it ends. A miss means a dashboard or rule built on these metrics
# shows the wrong history.
#
# Each transition must also get one `transition` line, as many by target and result as the histogram counts. With
# eBPF every one has at least one pass and the held one more than one, the pass histogram counts what the duration
# histogram counts, and where the hold probes attached the held transition's verdicts include the busy kworker
# sleeping in the function the patch changes, which `klp_watch_task_checks_total` shows too. Without eBPF no line
# has passes or verdicts. Every duration series has its 15 s bucket. Where the switch probes attached, every line with
# verdicts also says how its tasks were switched: the stack check's switches split into those from a pass and those
# the task made itself, exactly the switched verdicts; none forced; at least one task switched in each completed
# transition; and `klp_watch_task_switches_total` has every route.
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

for c in $(grep "^${H}_count" "$TF" | sed 's/^[^{]*{\([^}]*\)} .*$/\1/'); do
	grep -q "^${H}_bucket{$c,le=\"15\"} " "$TF" || fail "histogram: no 15 s bucket for {$c}"
done

kill -TERM "$WATCH_PID"; rc=0; wait "$WATCH_PID" || rc=$?; WATCH_PID=
[ "$rc" = 0 ] || fail "agent-exit: the agent exited $rc"

# The transition lines against the textfile the agent left.
hold_ret='"function":"klp_check_and_switch_task","program":"on_check_and_switch_task_ret","on_return":true,"attached":true'
holds=0
grep -q "$hold_ret" "$KLPW_WORK/agent.jsonl" && holds=1
switch_ret='"function":"klp_update_patch_state","program":"on_update_patch_state_ret","on_return":true,"attached":true'
switches=0
grep -q "$switch_ret" "$KLPW_WORK/agent.jsonl" && switches=1
out=$(python3 - "$KLPW_WORK/agent.jsonl" "$TF" "$KLPW_MODE" "$holds" "$switches" <<'EOF'
import json, re, sys
log, prom, mode, holds, switches = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1", sys.argv[5] == "1"
recs = [json.loads(l) for l in open(log) if l.startswith("{")]
ts = [r for r in recs if r["event"] == "transition"]
def series(name):
    out = {}
    for line in open(prom):
        m = re.match(r'^' + name + r'\{target="([^"]+)",result="([^"]+)"\} (\S+)$', line)
        if m:
            out[(m.group(1), m.group(2))] = float(m.group(3))
    return out
want = {k: int(v) for k, v in series("klp_watch_transition_duration_seconds_count").items()}
got = {}
for t in ts:
    got[(t["target"], t["result"])] = got.get((t["target"], t["result"]), 0) + 1
if got != want:
    sys.exit(f"lines: transition lines {got} != histogram counts {want}")
if mode == "ebpf":
    # The pre-patch callback error cancels its transition before the first pass.
    if any("passes" not in t or t["passes"] < (t["result"] != "cancelled") for t in ts):
        sys.exit(f"passes: a transition with no pass: {ts}")
    held = [t for t in ts if t["result"] == "reversed"]
    if len(held) != 1 or held[0]["passes"] < 2:
        sys.exit(f"passes: the held transition made fewer than 2 passes: {held}")
    passes = {k: int(v) for k, v in series("klp_watch_transition_passes_count").items()}
    if passes != want:
        sys.exit(f"passes: pass histogram counts {passes} != duration counts {want}")
    if holds:
        if held[0].get("checks", {}).get("sleeping", 0) < 1:
            sys.exit(f"checks: the held transition has no sleeping verdict: {held[0]}")
        m = re.search(r'^klp_watch_task_checks_total\{verdict="sleeping_on_patched"\} (\d+)$', open(prom).read(), re.M)
        if not m or int(m.group(1)) < 1:
            sys.exit("checks: klp_watch_task_checks_total shows no sleeping verdict")
    if holds and switches:
        for t in ts:
            c = t.get("checks")
            if c is None:
                continue
            w = c.get("switches")
            if w is None:
                sys.exit(f"switches: a transition with verdicts but no switches: {t}")
            if w["check"] + w["self"] != c["switched"]:
                sys.exit(f"switches: check + self is not the switched verdicts: {t}")
            if w["forced"] != 0:
                sys.exit(f"switches: forced where nothing was forced: {t}")
            if t["result"] == "completed" and sum(w.values()) < 1:
                sys.exit(f"switches: a completed transition switched no task: {t}")
        text = open(prom).read()
        for route in ("check", "self", "exit", "forced"):
            if not re.search(r'^klp_watch_task_switches_total\{route="' + route + r'"\} \d+$', text, re.M):
                sys.exit(f"switches: klp_watch_task_switches_total has no {route} route")
        print("switches " + "; ".join(f'{t["target"]}/{t["result"]} {t["checks"]["switches"]}' for t in ts
                                       if t.get("checks")))
else:
    if any("passes" in t or "checks" in t for t in ts):
        sys.exit(f"lines: passes or verdicts without eBPF: {ts}")
print(f"{len(ts)} transition lines, hold probes {'attached' if holds else 'not attached'}, "
      f"switch probes {'attached' if switches else 'not attached'}")
EOF
) || fail "$out"
log "$out"
unload_mod $P
unload_mod $BUSY
pass
