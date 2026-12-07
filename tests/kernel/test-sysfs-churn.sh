#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# /sys/kernel/livepatch changing while it is read. One patch (test_klp_livepatch) is enabled, disabled and removed
# 20 times in a row while `klp-watch status --json` runs over and over. Every status run must exit with a monitoring
# code (0 to 2, never 3 for UNKNOWN), print valid JSON, and never list a patch whose enabled or transition state is
# unknown: a patch removed while it was read is left out, not shown with its attributes missing. klp-watch itself
# must report every step the kernel logged and exit 0. A miss means a patch rollout makes monitoring flap to UNKNOWN
# or show a patch that is already gone.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_livepatch
N=20
SD=$KLPW_WORK/status-churn
rm -rf "$SD"; mkdir -p "$SD"

# status in a loop, each run's output and exit code kept; it ends by itself after 120 s if the test stops early.
timeout 120 sh -c 'i=0; while [ ! -e "$1/stop" ]; do
	i=$((i + 1)); rc=0; "$2" status --json --no-state > "$1/$i.json" 2> "$1/$i.err" || rc=$?; echo "$i $rc" >> "$1/rc"
done' sh "$SD" "$KLPW_BIN" &
STATUS_LOOP=$!
watch_start
for i in $(seq $N); do
	load_lp $P
	watch_saw $P
	disable_lp $P
	unload_mod $P
done
touch "$SD/stop"; wait "$STATUS_LOOP" 2> /dev/null
watch_stop
RUNS=$(wc -l < "$SD/rc")
[ "$RUNS" -ge $N ] || fail "premise: only $RUNS status runs during $N cycles"
python3 -I - "$SD" <<'PY' > "$SD/verdict.txt" 2>&1 || fail "status-churn: $(head -c 400 "$SD/verdict.txt")"
import json, os, sys
d = sys.argv[1]
bad = []
for line in open(os.path.join(d, "rc")):
    i, rc = line.split()
    if rc not in ("0", "1", "2"):
        bad.append(f"run {i} exit {rc}: {open(os.path.join(d, i + '.err')).read().strip()[:120]}")
        continue
    try:
        r = json.load(open(os.path.join(d, i + ".json")))
    except ValueError as e:
        bad.append(f"run {i}: not JSON ({e})")
        continue
    for p in r.get("patches", []):
        if p.get("enabled") is None or p.get("transition") is None:
            bad.append(f"run {i}: patch {p.get('name')} listed with enabled={p.get('enabled')} "
                       f"transition={p.get('transition')}")
if bad:
    print(f"{len(bad)} bad run(s): " + "; ".join(bad[:5]))
    sys.exit(1)
PY
echo "# $RUNS status runs over $N cycles"
capture_kmsg
oracle transitions
pass
