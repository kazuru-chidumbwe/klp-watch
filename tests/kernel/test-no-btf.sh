#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The kernel's BTF unreadable: /sys/kernel/btf/vmlinux is hidden behind an empty file, in a mount namespace of
# klp-watch's own, so nothing else on the guest is touched. The hold probes need BTF (the offset of the thread id in
# struct task_struct) and must report themselves not attached, saying why; every other probe must still attach; a
# held transition must still be reported with the holding task and a reason inferred from /proc, never one marked
# as the kernel's; and klp-watch must exit 0. A miss means a kernel built without BTF loses all of klp-watch's
# tracing, or gets reasons that claim to be the kernel's.
. "$(dirname "$0")/lib.sh"
test_init
ebpf_only "the hold probes and BTF are eBPF only"
command -v unshare > /dev/null || probe_skip "no unshare on this guest"
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
BTF=/sys/kernel/btf/vmlinux

# klp-watch, run through a wrapper that hides the BTF in a private mount namespace (exec all the way down, so the
# wrapper's pid is klp-watch's).
: > "$KLPW_WORK/empty-btf"
REAL_BIN=$KLPW_BIN
KLPW_BIN=$KLPW_WORK/klp-watch-no-btf
cat > "$KLPW_BIN" <<EOF
#!/bin/sh
if [ -e $BTF ]; then
	exec unshare -m sh -c 'mount --bind "\$0" $BTF && exec "\$@"' "$KLPW_WORK/empty-btf" "$REAL_BIN" "\$@"
fi
exec "$REAL_BIN" "\$@"
EOF
chmod 755 "$KLPW_BIN"
# Premise: inside the wrapper, the BTF really reads empty.
[ -e $BTF ] && { unshare -m sh -c "mount --bind '$KLPW_WORK/empty-btf' $BTF && test ! -s $BTF" ||
	probe_skip "cannot hide $BTF in a mount namespace"; }

load_mod $BUSY block_transition=1
watch_start
load_lp_nowait $P
sleep 2
lp_in_transition $P || probe_skip "the transition completed before it could be held"
sleep 2
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
sleep 1
watch_stop
python3 -I - "$KLPW_WORK/watch.jsonl" <<'PY' || fail "probes-without-btf: $(cat "$KLPW_WORK/probes.txt")"
import json, sys
recs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
probes = [r for r in recs if r.get("event") == "probe"]
hold = [p for p in probes if p["function"] == "klp_check_and_switch_task"]
other = [p for p in probes if p["function"] != "klp_check_and_switch_task"]
bad = [p for p in hold if p["attached"] or "kernel BTF" not in (p.get("error") or "")]
msg = []
if not hold:
    msg.append("no probe record for the hold probes")
if bad:
    msg.append(f"hold probes not reported as unattached for want of BTF: {bad}")
if not any(p["attached"] for p in other):
    msg.append(f"no other probe attached: {other}")
open(sys.argv[1].replace("watch.jsonl", "probes.txt"), "w").write("; ".join(msg))
sys.exit(1 if msg else 0)
PY
capture_kmsg
oracle transitions
oracle blocked --patch $P --function busymod_work_func --no-kernel-holds
disable_lp $P
unload_mod $P
unload_mod $BUSY
pass
