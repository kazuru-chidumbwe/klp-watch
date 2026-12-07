#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The age of a held transition, as the agent and `status` report it. The patch is loaded between two of the agent's
# status rounds, 5 s apart, so the agent first sees the transition about 3.5 s after the kernel started it. With eBPF
# the agent must date the transition from the kernel's start, within 1 s, not from that first sight. In both modes
# `status`, run once with a fresh clock of its own, must report the age the agent's clock gives. A miss means a
# stalled transition is reported up to one status interval late, and a Nagios check and the agent disagree.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
EVERY=5
STATE=$KLPW_WORK/agent-state.json
OUT=$KLPW_WORK/agent.jsonl
rm -f "$STATE" "$KLPW_WORK/status-state.json"
near() { [ $(($1 - $2)) -le "$3" ] && [ $(($2 - $1)) -le "$3" ]; }  # near A B TOL: |A - B| <= TOL

load_mod $BUSY block_transition=1
noebpf=
[ "$KLPW_MODE" = noebpf ] && noebpf=--no-ebpf
"$KLPW_BIN" agent $noebpf --no-priority --status-every $EVERY --state "$STATE" --poll-ms 100 \
	--blocked-after-ms 500 > "$OUT" 2>> "$KLPW_WORK/agent.stderr" &
WATCH_PID=$!
loop_until 10 grep -q '"event":"start"' "$OUT" || fail "setup: the agent printed no start line"
# The first status round runs at the start; the next one about 5 s later.
sleep 1.5
T0=$(date +%s)
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before it could be held"
loop_until $((EVERY + 5)) grep -q "\"$P\":" "$STATE" || fail "setup: the agent saved no clock for $P"
since=$(grep -o "\"$P\":[0-9]*" "$STATE" | cut -d: -f2)
# Premise: the agent's first sight (its first in-transition alert) came at least 2 s after the load.
seen_ns=$(grep '"event":"alert"' "$OUT" | grep "\"code\":\"in-transition\",\"patch\":\"$P\"" |
	grep '"state":"firing"' | head -1 | grep -o '"wall_ns":[0-9]*' | cut -d: -f2)
[ -n "$seen_ns" ] || fail "setup: the agent raised no in-transition alert for $P"
seen=$((seen_ns / 1000000000))
[ $((seen - T0)) -ge 2 ] || fail "premise: the agent saw the transition $((seen - T0)) s after the load, not >= 2 s"

# status with a fresh clock of its own: the age must be the agent's, not 0.
"$KLPW_BIN" status --json --state "$KLPW_WORK/status-state.json" --agent-state "$STATE" \
	> "$KLPW_WORK/status.json" || true
now=$(date +%s)
age=$(grep -o "$P is patching, for [0-9]* s" "$KLPW_WORK/status.json" | grep -o '[0-9]* s' | cut -d' ' -f1)
# Control: the same run without the agent's clock starts at 0.
"$KLPW_BIN" status --json --state "$KLPW_WORK/status-state-2.json" --agent-state "$KLPW_WORK/none.json" \
	> "$KLPW_WORK/status-control.json" || true
lp_in_transition $P || fail "premise: the transition was released before the status runs"

set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
kill -TERM "$WATCH_PID"; rc=0; wait "$WATCH_PID" || rc=$?; WATCH_PID=
[ "$rc" = 0 ] || fail "agent-exit: the agent exited $rc"

if [ "$KLPW_MODE" = ebpf ]; then
	assert agent-kernel-start near "$since" "$T0" 1
else
	assert agent-first-sight  near "$since" "$seen" 1
fi
assert status-has-age      [ -n "$age" ]
assert status-agent-age    near "$age" $((now - since)) 1
assert status-control-zero grep -q "$P is patching, for 0 s so far" "$KLPW_WORK/status-control.json"
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
