#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Two builds of klp-watch on the same transitions: the one under test and KLPW_OTHER_BIN (default: the file `other`
# beside this script), for example one whose eBPF programs were built from another language or by another compiler.
# Both must report the same events in the same order, with the same threads, arguments, return values and verdict
# counts, and name the same task and function for a held transition. Only the probes' own times may differ. Skipped
# when there is no second build.
. "$(dirname "$0")/lib.sh"
test_init
OTHER=${KLPW_OTHER_BIN:-$HERE/other}
ebpf_only "it compares eBPF programs"
[ -x "$OTHER" ] || declared_skip "no second build at $OTHER"
BUSY=test_klp_callbacks_busy
"$OTHER" --poll-ms 100 --blocked-after-ms 500 > "$KLPW_WORK/other.jsonl" 2> "$KLPW_WORK/other.stderr" &
OTHER_PID=$!
stop_other() { kill -TERM "$OTHER_PID" 2> /dev/null; wait "$OTHER_PID" 2> /dev/null; }
trap 'rc=$?; stop_other; (exit $rc); cleanup' EXIT
loop_until 10 grep -q '"event":"start"' "$KLPW_WORK/other.jsonl" || fail "setup: the second build printed no start line"
watch_start

for i in $(seq 1 20); do
	load_lp test_klp_livepatch
	disable_lp test_klp_livepatch
	unload_mod test_klp_livepatch
done
for i in $(seq 1 5); do
	load_lp test_klp_livepatch
	load_lp test_klp_atomic_replace replace=1
	loop_until 30 lp_gone test_klp_livepatch || fail "setup: the old patch stayed after the replace"
	disable_lp test_klp_atomic_replace
	unload_mod test_klp_atomic_replace
	unload_mod test_klp_livepatch
done
load_failing_lp klpw_fail
load_mod $BUSY block_transition=1
load_lp_nowait test_klp_callbacks_demo
sleep 3
lp_in_transition test_klp_callbacks_demo || probe_skip "the transition completed before it could be held"
set_param $BUSY block_transition 0
loop_until 60 lp_settled test_klp_callbacks_demo || fail "setup: no settle after the release"
disable_lp test_klp_callbacks_demo
unload_mod test_klp_callbacks_demo
unload_mod $BUSY
sleep 1
stop_other
watch_stop
out=$(python3 - "$KLPW_WORK/watch.jsonl" "$KLPW_WORK/other.jsonl" <<'EOF'
import json, sys
def read(f):
    rs = [json.loads(l) for l in open(f) if l.startswith("{")]
    klp = [r for r in rs if r["event"] == "klp"]
    ev = [{k: v for k, v in r.items() if k not in ("ts_ns", "wall_ns")} for r in klp]
    busy = {(b.get("tid"), b.get("function")) for r in rs if r["event"] == "blocked" for b in (r.get("tasks") or [r]) if b.get("function")}
    return ev, [r["ts_ns"] for r in klp], busy
(a, ta, ba), (b, tb, bb) = read(sys.argv[1]), read(sys.argv[2])
if len(a) != len(b):
    sys.exit(f"two-builds: {len(a)} events against {len(b)}")
for i, (x, y) in enumerate(zip(a, b)):
    if x != y:
        sys.exit(f"two-builds: event {i} differs: {x} against {y}")
n = sum("checks" in x for x in a)
if len(a) < 200 or n < 60:
    sys.exit(f"two-builds: premise: only {len(a)} events, {n} with verdict counts")
if ba != bb:
    sys.exit(f"two-builds: held by {sorted(ba, key=str)} against {sorted(bb, key=str)}")
d = sorted(abs(x - y) for x, y in zip(ta, tb))
print(f"{len(a)} events equal, {n} with verdict counts; named holders {len(ba)}; times differ by median {d[len(d) // 2]} ns, at most {d[-1]} ns")
EOF
) || fail "$out"
log "$out"
echo "# $out"
pass
