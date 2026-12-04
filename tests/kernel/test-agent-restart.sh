#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The agent killed (SIGKILL) and started again while a transition is held, after it raised transition-stalled. The
# restarted agent must raise transition-stalled again within 3 s, not after another --stall-after (6 s here), and
# resolve it once the transition completes. A miss means a restart (Restart=on-failure, an upgrade) silences a
# stalled transition for up to --stall-after (600 s by default).
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
STALL=6
STATE=$KLPW_WORK/agent-state.json
rm -f "$STATE"

# agent_start OUT: the agent (with eBPF unless the mode is noebpf), one status round a second.
agent_start() {
	local noebpf=
	[ "$KLPW_MODE" = noebpf ] && noebpf=--no-ebpf
	"$KLPW_BIN" agent $noebpf --no-priority --status-every 1 --stall-after $STALL --state "$STATE" \
		--poll-ms 100 --blocked-after-ms 500 > "$1" 2>> "$KLPW_WORK/agent.stderr" &
	WATCH_PID=$!
	loop_until 10 grep -q '"event":"start"' "$1" || fail "setup: the agent printed no start line"
}
alert() { grep -q "\"event\":\"alert\".*\"code\":\"transition-stalled\",\"patch\":\"$P\".*\"state\":\"$2\"" "$1"; }

load_mod $BUSY block_transition=1
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before the agent started"
A1=$KLPW_WORK/agent1.jsonl
A2=$KLPW_WORK/agent2.jsonl
agent_start "$A1"
loop_until $((STALL + 5)) alert "$A1" firing || fail "stall-first: no transition-stalled within $((STALL + 5)) s"
kill -KILL "$WATCH_PID"; wait "$WATCH_PID" 2>/dev/null; WATCH_PID=
lp_in_transition $P || fail "setup: the transition ended while the agent was down"
sleep 2
agent_start "$A2"
loop_until 3 alert "$A2" firing ||
	fail "stall-after-restart: the restarted agent raised no transition-stalled within 3 s (--stall-after $STALL)"
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
loop_until 5 alert "$A2" resolved || fail "resolved: transition-stalled not resolved after the transition completed"
kill -TERM "$WATCH_PID"; rc=0; wait "$WATCH_PID" || rc=$?; WATCH_PID=
[ "$rc" = 0 ] || fail "agent-exit: the agent exited $rc"
tail -n1 "$A2" | grep -q '"event":"stop"' || fail "agent-exit: last line is not the stop record"
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
