#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# A live patch module that is still loading. The kernel shows the module in /sys/module with taint K before its
# init runs, and the patch directory appears only when the init enables the patch. klpw_slow waits 3 s in its init,
# so `status` and the agent's status rounds both meet the module in that window; neither may report it as a live
# patch module without a patch. The control is a real orphan: once the patch is disabled with the module left
# loaded, status must report module-without-patch. A miss means a false alarm on every slow or busy patch load, or
# a fix that also hides the orphans the finding exists for.
. "$(dirname "$0")/lib.sh"
test_init
noebpf_only "status and the agent's status rounds use no eBPF, so one mode is enough"
P=klpw_slow

watch_start
log "insmod $P delay_ms=3000 (in the background)"
insmod "$(ko $P)" delay_ms=3000 &
INS=$!
loop_until 2 mod_coming $P || fail "setup: $P never seen coming"
# Premise: the window exists, a module with taint K and no patch directory.
assert premise-taint-k grep -q K "/sys/module/$P/taint"
assert premise-no-dir lp_gone $P
"$KLPW_BIN" status --json --no-state > "$KLPW_WORK/status-coming.json" || true
assert premise-still-coming test "$(cat /sys/module/$P/initstate)" = coming
sleep 1.5   # more than one status round of the agent (--status-every 1) inside the window
wait $INS || fail "setup: insmod $P failed"
loop_until 60 lp_settled $P || fail "setup: $P did not settle"
assert premise-patched grep -q "^klpw_slow: this has been live patched" /proc/cmdline

assert status-quiet-while-coming sh -c "! grep -q '\"code\":\"module-without-patch\"' '$KLPW_WORK/status-coming.json'"

sleep 1.5   # one more status round with the patch settled
# The agent's lines up to here cover the whole load; none may name the module as an orphan.
head -n "$(wc -l < "$KLPW_WORK/watch.jsonl")" "$KLPW_WORK/watch.jsonl" > "$KLPW_WORK/watch-load.jsonl"
assert agent-quiet-while-coming sh -c "! grep -q '\"code\":\"module-without-patch\"' '$KLPW_WORK/watch-load.jsonl'"

# Control: a real orphan is still reported, by status and by the agent.
disable_lp $P
"$KLPW_BIN" status --json --no-state > "$KLPW_WORK/status-orphan.json" || true
assert orphan-reported grep -q '"code":"module-without-patch"' "$KLPW_WORK/status-orphan.json"
loop_until 5 grep -q '"code":"module-without-patch"' "$KLPW_WORK/watch.jsonl" || fail "orphan-alerted: the agent did not report the orphan within 5 s"
watch_stop
unload_mod $P
pass
