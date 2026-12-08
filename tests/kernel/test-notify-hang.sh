#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Notification endpoints that hang: a webhook that accepts the connection and never answers, and a sendmail that
# never exits. The agent must raise and resolve transition-stalled on time while both sends hang, give the webhook up
# after 15 s and stop sendmail after 30 s, logging each failure without the webhook's URL, and leave no child process
# behind; `--notify-test` must report the hung webhook as failed and exit 1. A miss means a broken mail relay or
# chat endpoint silences every later alert, or piles up processes.
. "$(dirname "$0")/lib.sh"
test_init
command -v curl > /dev/null || probe_skip "no curl on this guest"
command -v python3 > /dev/null || probe_skip "no python3 on this guest"
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
STALL=3
OUT=$KLPW_WORK/agent.jsonl
ERR=$KLPW_WORK/agent.stderr

# The webhook: accepts and holds every connection, answers nothing, and ends by itself after 120 s.
PORTF=$KLPW_WORK/port
rm -f "$PORTF"
timeout 120 python3 -I -c '
import socket, sys, time
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(16)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
held = []
while True:
    c, _ = s.accept()
    held.append(c)
' "$PORTF" &
LISTENER=$!
loop_until 5 test -s "$PORTF" || fail "setup: the hanging webhook did not start"
# The path holds a word that must never reach the log.
echo "generic http://127.0.0.1:$(cat "$PORTF")/secret-token-path" > "$KLPW_WORK/webhooks"
# The sendmail: reads the message, then never exits on its own (it ends after 120 s if nothing stops it).
cat > "$KLPW_WORK/sendmail" <<'EOF'
#!/bin/sh
cat > /dev/null
exec sleep 120
EOF
chmod 755 "$KLPW_WORK/sendmail"

# --notify-test against the same targets: the webhook is given up at 15 s, the command exits 1 and says which target
# failed, without its URL.
NT=$KLPW_WORK/notify-test.out
rc=0; timeout 60 "$KLPW_BIN" agent --notify-test --webhook-file "$KLPW_WORK/webhooks" > "$NT" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "notify-test-exit: --notify-test exited $rc, not 1, with the webhook hanging: $(head -c 300 "$NT")"
grep -q 'notify-test: generic target 1: failed: curl exit 28' "$NT" ||
	fail "notify-test-line: no failure line for the webhook: $(head -c 300 "$NT")"
! grep -q 'secret-token-path' "$NT" || fail "notify-test-url: --notify-test printed the webhook URL"

noebpf=
[ "$KLPW_MODE" = noebpf ] && noebpf=--no-ebpf
load_mod $BUSY block_transition=1
"$KLPW_BIN" agent $noebpf --no-priority --status-every 1 --stall-after $STALL --state "$KLPW_WORK/agent-state.json" \
	--poll-ms 100 --blocked-after-ms 500 --webhook-file "$KLPW_WORK/webhooks" --mail-to ops@example.invalid \
	--sendmail "$KLPW_WORK/sendmail" > "$OUT" 2> "$ERR" &
WATCH_PID=$!
loop_until 10 grep -q '"event":"start"' "$OUT" || fail "setup: the agent printed no start line"
load_lp_nowait $P
alert() { grep -q "\"event\":\"alert\".*\"code\":\"transition-stalled\",\"patch\":\"$P\".*\"state\":\"$1\"" "$OUT"; }
loop_until $((STALL + 5)) alert firing || fail "stall-fired: no transition-stalled within $((STALL + 5)) s"
T0=$(date +%s)
# Both sends of the firing alert now hang. The agent must go on: release the transition and see it resolved.
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
loop_until 5 alert resolved || fail "resolved-while-hung: transition-stalled not resolved within 5 s of the release"
[ $(($(date +%s) - T0)) -lt 15 ] || fail "premise: the resolution came after the webhook's limit, so nothing hung"
kill -0 "$WATCH_PID" 2> /dev/null || fail "agent-alive: the agent exited while a send hung"
# Two sends each (firing, resolution): curl gives up at 15 s (exit 28), sendmail is stopped at 30 s.
n_curl() { grep -c 'notify generic target 1 failed: curl exit 28' "$ERR"; }
n_mail() { grep -c 'notify mail failed: sendmail did not finish within 30 s' "$ERR"; }
# Each wait reads the count again on every try (a $(...) in loop_until's arguments would be read once).
curl_done() { [ "$(n_curl)" -ge 2 ]; }
mail_done() { [ "$(n_mail)" -ge 2 ]; }
loop_until 25 curl_done || fail "webhook-limit: $(n_curl) of 2 webhook sends failed within 25 s: $(tail -c 300 "$ERR")"
loop_until 40 mail_done || fail "mail-limit: $(n_mail) of 2 mail sends stopped within 40 s: $(tail -c 300 "$ERR")"
! grep -q 'secret-token-path' "$ERR" "$OUT" || fail "url-logged: the webhook URL appears in the agent's output"
loop_until 5 sh -c "! pgrep -P $WATCH_PID > /dev/null" ||
	fail "children-left: the agent still has child processes: $(pgrep -a -P "$WATCH_PID" | head -3)"
kill -TERM "$WATCH_PID"; rc=0; wait "$WATCH_PID" || rc=$?; WATCH_PID=
[ "$rc" = 0 ] || fail "agent-exit: the agent exited $rc"
tail -n1 "$OUT" | grep -q '"event":"stop"' || fail "agent-exit: last line is not the stop record"
kill "$LISTENER" 2> /dev/null; wait "$LISTENER" 2> /dev/null
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
