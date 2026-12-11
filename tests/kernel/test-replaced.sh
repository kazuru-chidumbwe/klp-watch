#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The functions a cumulative patch returns to their original code: test_klp_livepatch changes cmdline_proc_show,
# and test_klp_atomic_replace (replace=1), which changes only meminfo_proc_show, replaces it. `status --json` must
# list each patch's function entries while both are loaded. The agent must print one `replaced` line naming the old
# patch and vmlinux/cmdline_proc_show,1, the function the replacement returned to its original code: with eBPF on
# every kernel, where the enable probe reads the patch's `replace` flag (its `klp` line must say `replace: true`),
# and without eBPF where sysfs shows `replace` (Linux 6.11 and later); elsewhere it cannot tell a replacement from a
# disable and must print none. A miss means an operator is not told that a fix an earlier patch carried is no longer
# in force.
. "$(dirname "$0")/lib.sh"
test_init
OLD=test_klp_livepatch
NEW=test_klp_atomic_replace

noebpf=
[ "$KLPW_MODE" = noebpf ] && noebpf=--no-ebpf
"$KLPW_BIN" agent $noebpf --no-priority --no-state --status-every 1 --poll-ms 100 \
	> "$KLPW_WORK/agent.jsonl" 2> "$KLPW_WORK/agent.stderr" &
WATCH_PID=$!
loop_until 10 grep -q '"event":"start"' "$KLPW_WORK/agent.jsonl" || fail "setup: the agent printed no start line"

load_lp $OLD
sleep 2   # two status rounds see the old patch alone
"$KLPW_BIN" status --json > "$KLPW_WORK/status-old.json" || true
python3 - "$KLPW_WORK/status-old.json" "$OLD" <<'EOF' || fail "entries: status --json does not list the old patch's function"
import json, sys
s = json.load(open(sys.argv[1]))
p = [p for p in s["patches"] if p["name"] == sys.argv[2]]
assert p and any("cmdline_proc_show,1" in o["function_entries"] for o in p[0]["objects"] if o["name"] == "vmlinux"), p
EOF
load_lp $NEW replace=1
loop_until 30 lp_gone $OLD || fail "setup: $OLD still in sysfs after the replace"
assert premise-old-gone sh -c "! grep -q 'this has been live patched' /proc/cmdline"
sleep 2.5   # two status rounds see the old patch gone

has_replace=0
[ -e "$LP/$NEW/replace" ] && has_replace=1
out=$(python3 - "$KLPW_WORK/agent.jsonl" "$NEW" "$OLD" "$has_replace" "$KLPW_MODE" <<'EOF'
import json, sys
log, new, old, has_replace, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1", sys.argv[5]
rs = [json.loads(l) for l in open(log) if l.startswith("{")]
rep = [r for r in rs if r["event"] == "replaced"]
if mode == "ebpf":
    enables = [r for r in rs if r["event"] == "klp" and r["function"] == "klp_enable_patch" and "ret" not in r]
    if [r.get("replace") for r in enables] != [False, True]:
        sys.exit(f"flag: enable lines {enables}, want replace false for {old} then true for {new}")
if has_replace or mode == "ebpf":
    want = [{"patch": new, "replaced": [old], "returned": ["vmlinux/cmdline_proc_show,1"]}]
    got = [{k: r[k] for k in ("patch", "replaced", "returned")} for r in rep]
    if got != want:
        sys.exit(f"replaced: {got}, want {want}")
    print("replaced line as expected")
else:
    if rep:
        sys.exit(f"replaced: a line before Linux 6.11, where sysfs has no replace attribute: {rep}")
    print("no replace attribute: no replaced line, as expected")
EOF
) || fail "$out"
log "$out"

kill -TERM "$WATCH_PID"; rc=0; wait "$WATCH_PID" || rc=$?; WATCH_PID=
[ "$rc" = 0 ] || fail "agent-exit: the agent exited $rc"
disable_lp $NEW
unload_mod $NEW
unload_mod $OLD
pass
