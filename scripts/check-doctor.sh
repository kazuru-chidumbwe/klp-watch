#!/bin/bash
# klp-watch doctor acceptance test, run inside a throwaway guest as the unprivileged user (sudo for the root
# runs). Expected results are fixed here before any run. The quirks are checked against oracles independent
# of doctor: the kernel version for the forced-transition quirk, a grep of the kernel config for kpatch-build.
# With LOCKDOWN=1 the last step raises lockdown to confidentiality, which lasts until the guest reboots.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$HERE/../target/release/klp-watch}
pass=0; fail=0; skip=0
ok()   { echo "PASS $1"; pass=$((pass + 1)); }
bad()  { echo "FAIL $1${2:+: $2}"; fail=$((fail + 1)); }
expect() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
# jv FILE EXPR: evaluate a Python expression over the JSON report d
jv() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print($2)" "$1"; }

rel=$(uname -r)
echo "kernel $rel, user $(id -un), binary $($BIN --version)"
nprobes=9

# 1. Root: every probe attaches, the eBPF agent is recommended, nothing needs attention.
sudo $BIN doctor --json > /tmp/d-root.json; rc=$?
expect root-exit-0            [ "$rc" = 0 ]
expect root-verified          [ "$(jv /tmp/d-root.json 'd["verified"]')" = True ]
expect root-recommends-ebpf   [ "$(jv /tmp/d-root.json 'd["recommended"]')" = ebpf-agent ]
expect root-all-attached      [ "$(jv /tmp/d-root.json 'sum(1 for p in d["probes"] if p["attached"])')" = $nprobes ]
expect root-livepatch-ok      [ "$(jv /tmp/d-root.json '[c["level"] for c in d["checks"] if c["id"]=="livepatch"][0]')" = ok ]

# 2. The probes are gone once doctor exits (no klp_ entry left in the kernel's kprobe list).
if sudo test -r /sys/kernel/debug/kprobes/list; then
	left=$(sudo grep -c ' klp_' /sys/kernel/debug/kprobes/list)
	expect root-probes-detached [ "$left" = 0 ]
else
	echo "SKIP root-probes-detached: /sys/kernel/debug/kprobes/list not readable"; skip=$((skip + 1))
fi

# 3. Quirks against independent oracles.
major=${rel%%.*}; rest=${rel#*.}; minor=${rest%%[.-]*}
want_force=False; [ "$major" -lt 5 ] || { [ "$major" = 5 ] && [ "$minor" -lt 18 ]; } && want_force=True
expect quirk-force-by-version [ "$(jv /tmp/d-root.json 'any(q["code"]=="force-marks-all" for q in d["quirks"])')" = $want_force ]
want_kp=False
grep -qE '^CONFIG_(X86_KERNEL_IBT|GCC_PLUGIN_LATENT_ENTROPY|GCC_PLUGIN_RANDSTRUCT)=y' /boot/config-$rel 2>/dev/null && want_kp=True
expect quirk-kpatch-by-config [ "$(jv /tmp/d-root.json 'any(q["code"]=="kpatch-build-refuses" for q in d["quirks"])')" = $want_kp ]

# 4. Unprivileged: probes looked up, not attached; still the eBPF agent; exit 1 because of the warning.
$BIN doctor --json > /tmp/d-user.json; rc=$?
expect user-exit-1            [ "$rc" = 1 ]
expect user-not-verified      [ "$(jv /tmp/d-user.json 'd["verified"]')" = False ]
expect user-recommends-ebpf   [ "$(jv /tmp/d-user.json 'd["recommended"]')" = ebpf-agent ]
expect user-privileges-warn   [ "$(jv /tmp/d-user.json '[c["level"] for c in d["checks"] if c["id"]=="privileges"][0]')" = warning ]
expect user-kallsyms-all      [ "$(jv /tmp/d-user.json 'sum(1 for p in d["probes"] if p["in_kallsyms"])')" = $nprobes ]

# 5. Root with --no-attach: nothing loaded, nothing to warn about.
sudo $BIN doctor --json --no-attach > /tmp/d-noattach.json; rc=$?
expect noattach-exit-0        [ "$rc" = 0 ]
expect noattach-not-verified  [ "$(jv /tmp/d-noattach.json 'd["verified"]')" = False ]

# 6. Text output names the command to run.
expect text-recommendation    sh -c "sudo $BIN doctor | grep -qx 'Recommended: klp-watch agent'"
sudo $BIN doctor

# 7. Lockdown confidentiality refuses kprobes: the probes fail to attach and polling is recommended.
if [ "${LOCKDOWN:-0}" = 1 ]; then
	if [ -w /sys/kernel/security/lockdown ] || sudo test -e /sys/kernel/security/lockdown; then
		echo confidentiality | sudo tee /sys/kernel/security/lockdown > /dev/null
		echo "lockdown now: $(cat /sys/kernel/security/lockdown)"
		sudo $BIN doctor --json > /tmp/d-lock.json; rc=$?
		expect lock-exit-1             [ "$rc" = 1 ]
		expect lock-recommends-polling [ "$(jv /tmp/d-lock.json 'd["recommended"]')" = no-ebpf-agent ]
		expect lock-none-attached      [ "$(jv /tmp/d-lock.json 'sum(1 for p in d["probes"] if p["attached"])')" = 0 ]
		expect lock-check-fail         [ "$(jv /tmp/d-lock.json '[c["level"] for c in d["checks"] if c["id"]=="lockdown"][0]')" = fail ]
		sudo $BIN doctor
	else
		echo "SKIP lockdown: no lockdown LSM"; skip=$((skip + 1))
	fi
fi

echo "RESULT pass=$pass fail=$fail skip=$skip kernel=$rel"
[ "$fail" = 0 ]
