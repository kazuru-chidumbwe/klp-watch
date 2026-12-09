#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Run the kernel tests and print TAP version 13. Loads kernel modules: run it as root in a throwaway VM, never on
# a host you care about.
#
#   run-tests.sh [--mode ebpf|noebpf|both] [--bin PATH] [--mods DIR] [--results DIR] [--keep] [--fresh-boot]
#                [TEST...]
#
# Every test runs once per mode. A run that cannot test what it says fails with "Bail out!", never with a pass.
set -u
export LC_ALL=C
# No bytecode next to the oracle: a test run must leave the tree it ran from unchanged.
export PYTHONDONTWRITEBYTECODE=1
HERE=$(cd "$(dirname "$0")" && pwd)

MODE=both; BIN=$HERE/../../target/release/klp-watch; MODS=; KEEP=0; FRESH=0
RESULTS=/tmp/klpw-tests-$(date +%Y%m%dT%H%M%S)
TESTS=()
while [ $# -gt 0 ]; do
	case $1 in
	--mode) MODE=$2; shift 2 ;;
	--bin) BIN=$2; shift 2 ;;
	--mods) MODS=$2; shift 2 ;;
	--results) RESULTS=$2; shift 2 ;;
	--keep) KEEP=1; shift ;;
	--fresh-boot) FRESH=1; shift ;;
	-h|--help) sed -n 4,10p "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	-*) echo "unknown option $1" >&2; exit 2 ;;
	*) TESTS+=("$1"); shift ;;
	esac
done
case $MODE in both) MODES="ebpf noebpf" ;; ebpf|noebpf) MODES=$MODE ;; *) echo "bad --mode $MODE" >&2; exit 2 ;; esac
[ ${#TESTS[@]} -gt 0 ] || TESTS=($(cd "$HERE" && ls test-*.sh | sed 's/\.sh$//'))
TESTS=("${TESTS[@]%.sh}")

echo "TAP version 13"
bail() { echo "Bail out! $*"; exit 1; }

# ---- preflight: every gate, before any test ----

[ "$(id -u)" = 0 ] || bail "must run as root"
if [ "${KLPW_TEST_ALLOW_HOST:-0}" != 1 ] && ! systemd-detect-virt -q --vm 2>/dev/null; then
	bail "not a virtual machine (these tests load kernel modules; set KLPW_TEST_ALLOW_HOST=1 to override)"
fi
command -v python3 > /dev/null || bail "python3 is needed by the oracle"
out=$(python3 "$HERE/oracle.py" self-test 2>&1) || bail "oracle self-test failed: $out"
[ -x "$BIN" ] || bail "no klp-watch binary at $BIN"
BIN=$(readlink -f "$BIN")

doctor=$("$BIN" doctor --json); rc=$?
[ "$rc" -le 1 ] || bail "klp-watch doctor exit $rc: $(echo "$doctor" | python3 -c 'import json,sys; print(json.load(sys.stdin)["recommended"])' 2>/dev/null)"
dj() { echo "$doctor" | python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
for m in $MODES; do
	case $m in
	ebpf)   [ "$(dj 'd["modes"]["ebpf_agent"]["works"] and d["verified"]')" = True ] ||
			bail "eBPF mode needs every required probe attached: $(dj 'd["modes"]["ebpf_agent"]["reason"]')" ;;
	noebpf) [ "$(dj 'd["modes"]["no_ebpf_agent"]["works"]')" = True ] ||
			bail "polling mode: $(dj 'd["modes"]["no_ebpf_agent"]["reason"]')" ;;
	esac
done

# The kernel's record: dynamic debug on for kernel/livepatch (the init, completing and per-task lines are
# pr_debug), restored afterwards.
DDC=/sys/kernel/debug/dynamic_debug/control
[ -w "$DDC" ] || mount -t debugfs none /sys/kernel/debug 2>/dev/null
[ -w "$DDC" ] || bail "no dynamic debug control at $DDC (CONFIG_DYNAMIC_DEBUG and debugfs needed)"
DD_SAVED=$(grep '^kernel/livepatch' "$DDC" | awk -F'[: ]' '$4 ~ /p/ {print "file " $1 " line " $2 " +p"}')
restore_dd() {
	echo "file kernel/livepatch/* -p" > "$DDC"
	[ -n "$DD_SAVED" ] && echo "$DD_SAVED" > "$DDC"
}
trap restore_dd EXIT
echo "file kernel/livepatch/* +p" > "$DDC" || bail "cannot enable dynamic debug for kernel/livepatch"
grep -q '^kernel/livepatch/transition.c:[0-9]* \[livepatch\]klp_init_transition =p' "$DDC" ||
	bail "dynamic debug did not take for klp_init_transition"

# A clean start: nothing patched, no test module loaded.
[ -z "$(ls /sys/kernel/livepatch 2>/dev/null)" ] || bail "live patches already loaded: $(ls /sys/kernel/livepatch)"
lsmod | awk '$1 ~ /^(test_klp|klpw_)/' | grep -q . && bail "test modules already loaded"

# Right inputs: the modules were built for this kernel.
[ -n "$MODS" ] || MODS=$RESULTS/modules
if [ ! -f "$MODS/SOURCES" ]; then
	"$HERE/modules.sh" "$MODS" > "$RESULTS.modules.log" 2>&1 || bail "building the test modules failed: $(tail -1 "$RESULTS.modules.log" | cut -c1-200) (log $RESULTS.modules.log)"
fi
grep -q "^kernel $(uname -r)$" "$MODS/SOURCES" || bail "modules in $MODS were built for another kernel"

# Steady clocks: the oracle converts the kernel log's clock to CLOCK_MONOTONIC, which NTP slews for a while after
# boot. Wait (up to 5 minutes) until the two drift apart by less than 100 ppm.
clockcheck=$(python3 "$HERE/oracle.py" clock-steady --wait 300 2>&1) || bail "clocks not steady: $(echo "$clockcheck" | tail -1)"

mkdir -p "$RESULTS"
# A copy without .git (a test VM) gets the commit from whoever copied it in.
commit=${KLPW_HARNESS_COMMIT:-$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo unknown)}
dirty=$(git -C "$HERE" status --porcelain 2>/dev/null | grep -q . && echo " (dirty)")
echo "# klp-watch $("$BIN" --version | awk '{print $2}') sha256 $(sha256sum "$BIN" | cut -c1-16)"
echo "# harness $commit${dirty:-}"
echo "# kernel $(uname -r) $(uname -m)"
echo "# modules $(awk '/^tag /{print $2}' "$MODS/SOURCES") sources sha256 $(sha256sum "$MODS/SOURCES" | cut -c1-16)"
echo "# $(echo "$clockcheck" | tail -1) before the first test"
# Time sync slews CLOCK_MONOTONIC during a run, not only after boot (10 ms in 20 s on Ubuntu 24.04), and a test the
# slew crosses fails as `clock`. Test guests should run with it off from boot; the header records which it was.
ts=off; for u in systemd-timesyncd chronyd chrony ntpd ntp; do
	systemctl is-active --quiet "$u" 2>/dev/null && ts="on ($u)"
done
command -v systemctl > /dev/null || ts=unknown
echo "# time sync $ts"
echo "# modes $MODES; results $RESULTS"

# ---- the tests ----

n=0; total=$(( ${#TESTS[@]} * $(echo $MODES | wc -w) ))
echo "1..$total"
pass=0 fail=0 declared=0 probe=0 xfail=0 xpass=0
leaked() {
	[ -n "$(ls /sys/kernel/livepatch 2>/dev/null)" ] || lsmod | awk '$1 ~ /^(test_klp|klpw_)/' | grep -q .
}
# only_declared "MOD...": no patch is left in sysfs and every test module still loaded is one of MOD.
only_declared() {
	[ -z "$(ls /sys/kernel/livepatch 2>/dev/null)" ] || return 1
	local m
	for m in $(lsmod | awk '$1 ~ /^(test_klp|klpw_)/ {print $1}'); do [[ " $1 " == *" $m "* ]] || return 1; done
}
# With --fresh-boot, a test may leave the modules its "# klpw-leaves:" line names (state only a reboot clears),
# and no test may start after it in the same boot.
DIRTY=
for mode in $MODES; do
	for t in "${TESTS[@]}"; do
		n=$((n + 1))
		work=$RESULTS/$mode/$t
		# A results folder used before may hold an earlier run of this test (a failed test keeps its folder); its
		# clock marks would be calibrated with this run's, so each test starts from an empty folder.
		rm -rf -- "${work:?}"
		mkdir -p "$work"
		[ -z "$DIRTY" ] || bail "$t [$mode] would start after $DIRTY left state behind; run it in its own boot"
		if [ ! -f "$HERE/$t.sh" ]; then
			echo "not ok $n - $t [$mode]: no such test"; fail=$((fail + 1)); continue
		fi
		# 300 s per test, unless the test's header asks for more ("# klpw-timeout: S").
		limit=$(sed -n 's/^# klpw-timeout: \([0-9][0-9]*\)$/\1/p' "$HERE/$t.sh" | head -n1)
		leaves=$(sed -n 's/^# klpw-leaves: //p' "$HERE/$t.sh" | head -n1)
		KLPW_BIN=$BIN KLPW_MODS=$MODS KLPW_MODE=$mode KLPW_WORK=$work KLPW_FRESH_BOOT=$FRESH \
			timeout "${limit:-300}" bash "$HERE/$t.sh" > "$work/output.txt" 2>&1
		line=$(grep -E '^(not )?ok - ' "$work/output.txt" | tail -n1)
		notes=$(grep -E '^# ' "$work/output.txt")
		[ -n "$line" ] || line="not ok - $t: no result line (timeout or crash)"
		# The runner classifies the result line, not the exit status.
		case $line in
		"ok - "*"# SKIP (declared)"*) declared=$((declared + 1)) ;;
		"ok - "*"# SKIP (probe)"*)    probe=$((probe + 1)) ;;
		"ok - "*"# SKIP"*)            fail=$((fail + 1)); line="not ok${line#ok} (undeclared skip)" ;;
		"not ok - "*"# TODO"*)        xfail=$((xfail + 1)) ;;
		"ok - "*"# TODO"*)            xpass=$((xpass + 1)) ;;
		"ok - "*)                     pass=$((pass + 1)) ;;
		*)                            fail=$((fail + 1)) ;;
		esac
		# A test that leaves a patch or module loaded fails, and the next test must not start dirty. The one exception
		# is a --fresh-boot run of a test that declares what it leaves; it ends the boot's tests.
		if leaked && [ "$FRESH" = 1 ] && [ -n "$leaves" ] && only_declared "$leaves"; then
			DIRTY="$t [$mode]"
			notes="${notes:+$notes
}# left loaded, as declared: $(lsmod | awk '$1 ~ /^(test_klp|klpw_)/ {print $1}' | tr '\n' ' ')"
		elif leaked; then
			case $line in "ok - "*) pass=$((pass - 1)); fail=$((fail + 1)) ;; esac
			line="not ok - $t: left a patch or module loaded"
			for p in /sys/kernel/livepatch/*; do [ -e "$p" ] && echo 0 > "$p/enabled"; done
			sleep 3
			for m in $(lsmod | awk '$1 ~ /^(test_klp|klpw_)/ {print $1}'); do rmmod "$m"; done
			leaked && { echo "${line/ - / $n - } [$mode]"; bail "cannot clean up after $t; later tests would start dirty"; }
		fi
		echo "${line/ - / $n - } [$mode]"
		[ -n "$notes" ] && echo "$notes"
		if [[ $line == "ok - "* ]] && [ "$KEEP" = 0 ]; then rm -rf "$work"; fi
	done
done
echo "# pass:$pass fail:$fail declared-skip:$declared probe-skip:$probe xfail:$xfail xpass:$xpass"
[ "$fail" = 0 ] && [ "$xpass" = 0 ]
