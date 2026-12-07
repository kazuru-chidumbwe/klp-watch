#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# `status` run by a user that cannot keep its state file, during a transition held open past the stall limit. The
# age of a transition lives in that file, so such a user can never see transition-stalled; status must say so with
# state-unwritable, and must not stay a plain warning in silence. Root with a writable state file is the control:
# the same held transition becomes critical. A miss means a Nagios check stays WARNING while a patch is stuck.
. "$(dirname "$0")/lib.sh"
test_init
noebpf_only "status uses no eBPF, so one mode is enough"
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy

# A copy the unprivileged user can run, in a folder it can enter but not write.
D=$(mktemp -d /tmp/klpw-status-state.XXXXXX)
chmod 755 "$D"
cp "$KLPW_BIN" "$D/klp-watch" && chmod 755 "$D/klp-watch"
id nobody > /dev/null 2>&1 || declared_skip "no user nobody on this system"
as_nobody() { runuser -u nobody -- "$D/klp-watch" "$@"; }
# Premise: nobody cannot create the default state file (root's /run/klp-watch, or no such folder).
as_nobody status --no-state > /dev/null; [ $? -le 3 ] || fail "setup: nobody cannot run klp-watch"
runuser -u nobody -- sh -c 'mkdir -p /run/klp-watch && : > /run/klp-watch/status-state.json' 2> /dev/null &&
	fail "setup: nobody can write /run/klp-watch/status-state.json"

load_mod $BUSY block_transition=1
load_lp_nowait $P
sleep 2
lp_in_transition $P || probe_skip "the transition completed before it could be held"

# Unwritable state: two runs 2 s apart, past a 1 s stall limit.
as_nobody status --json --stall-after 1 > "$KLPW_WORK/nobody-1.json"; rc1=$?
sleep 2
as_nobody status --json --stall-after 1 > "$KLPW_WORK/nobody-2.json" 2> "$KLPW_WORK/nobody-2.err"; rc2=$?
# Writable state (control): the same two runs as root with its own state file.
as_root() { "$D/klp-watch" status --json --stall-after 1 --state "$D/state.json" --agent-state "$D/no-agent.json"; }
as_root > "$KLPW_WORK/root-1.json"; rr1=$?
sleep 2
as_root > "$KLPW_WORK/root-2.json"; rr2=$?
lp_in_transition $P || fail "premise: the transition was released before the last run"

set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
rm -rf "$D"

assert nobody-warning      [ "$rc1$rc2" = 11 ]
assert nobody-says-why     grep -q '"code":"state-unwritable"' "$KLPW_WORK/nobody-2.json"
assert nobody-names-file   grep -q '/run/klp-watch/status-state.json' "$KLPW_WORK/nobody-2.json"
assert nobody-not-stalled  sh -c "! grep -q '\"code\":\"transition-stalled\"' '$KLPW_WORK/nobody-2.json'"
assert root-first-warning  [ "$rr1" = 1 ]
assert root-stalled        [ "$rr2" = 2 ]
assert root-says-stalled   grep -q '"code":"transition-stalled"' "$KLPW_WORK/root-2.json"
assert root-no-unwritable  sh -c "! grep -q 'state-unwritable' '$KLPW_WORK/root-1.json' '$KLPW_WORK/root-2.json'"
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
