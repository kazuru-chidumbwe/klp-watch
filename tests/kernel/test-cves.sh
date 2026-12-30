#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# `klp-watch cves` through one patch's life: not loaded, held in transition by a busy kworker, in force, disabled with
# its module still loaded, unloaded, and replaced by a cumulative patch that does not list its CVE. At each step the
# command must give the state that sysfs shows, and the exit status that goes with it. Then the list from an RPM
# package, through a stand-in for rpm: as on RHEL, the package owns the module in /usr/lib/kpatch, and /var/lib/kpatch
# has a copy that no package owns. A miss means an operator is told that a fix is in force while
# tasks still run the old code. The ids and the mapping are made up.
. "$(dirname "$0")/lib.sh"
test_init
P=test_klp_callbacks_demo
BUSY=test_klp_callbacks_busy
OLD=test_klp_livepatch
NEW=test_klp_atomic_replace
MAP=$KLPW_WORK/map.txt
printf '%s CVE-0000-0001 CVE-0000-0002\n%s CVE-0000-0003\n' "$P" "$OLD" > "$MAP"

# want TAG MODULE STATE EXIT: the state of MODULE's CVEs, and the exit status.
want() {
	local rc=0 got
	"$KLPW_BIN" cves --no-rpm --json --map "$MAP" > "$KLPW_WORK/cves-$1.json" || rc=$?
	got=$(python3 -c 'import json, sys
r = json.load(open(sys.argv[1]))
print(*sorted({x["state"] for x in r["rows"] if x["patch"] == sys.argv[2]}))' "$KLPW_WORK/cves-$1.json" "$2")
	[ "$got" = "$3" ] || fail "cves-$1: $2 is '$got', want '$3'"
	[ "$rc" = "$4" ] || fail "cves-$1: exit $rc, want $4"
}

want before "$P" not-loaded 1
load_mod $BUSY block_transition=1
load_lp_nowait $P
sleep 1
lp_in_transition $P || probe_skip "the transition completed before it could be held"
want held "$P" applying 1
lp_in_transition $P || probe_skip "the transition completed while it was read"
set_param $BUSY block_transition 0
loop_until 60 lp_settled $P || fail "setup: $P did not settle after the release"
want settled "$P" in-force 1   # 1: the other patch in the mapping is not loaded
load_lp $OLD
want both "$OLD" in-force 0
disable_lp $OLD
want disabled "$OLD" disabled 1
unload_mod $OLD
want withdrawn "$OLD" not-loaded 1
disable_lp $P
unload_mod $P
unload_mod $BUSY
load_lp $OLD
load_lp $NEW replace=1
loop_until 30 lp_gone $OLD || fail "setup: $OLD still in sysfs after the replace"
want replaced "$OLD" disabled 1
grep -q "\"patches_without_cves\":\[\"$NEW\"\]" "$KLPW_WORK/cves-replaced.json" || fail "cves-replaced: $NEW is not listed as a patch without CVEs"
disable_lp $NEW
unload_mod $NEW
unload_mod $OLD

BIN=$KLPW_WORK/bin
R=$(uname -r)
mkdir -p "$BIN"
cat > "$BIN/rpm" <<'EOF'
#!/bin/sh
case "$*" in
"-qf /usr/lib/kpatch/"*) echo made-up-1-1 ;;
"-q --changelog made-up-1-1") printf '* Tue Dec 01 2026 A <a@example.org> [1-1.x]\n- fix {CVE-0000-0004}\n' ;;
*) echo "file is not owned by any package"; exit 1 ;;
esac
EOF
chmod +x "$BIN/rpm"
for d in /var/lib/kpatch /usr/lib/kpatch; do
	[ ! -e "$d" ] || probe_skip "$d is already there"
done
trap 'rc=$?; rm -rf /var/lib/kpatch /usr/lib/kpatch; (exit $rc); cleanup' EXIT
for d in /var/lib/kpatch /usr/lib/kpatch; do
	mkdir -p "$d/$R" && : > "$d/$R/test-klp-livepatch.ko"
done
load_lp $OLD
rc=0
PATH=$BIN:$PATH "$KLPW_BIN" cves > "$KLPW_WORK/cves-rpm.txt" || rc=$?
[ "$rc" = 0 ] || fail "cves-rpm: exit $rc, want 0"
grep -qx "CVE-0000-0004  $OLD  in force (listed by changelog of made-up-1-1)" "$KLPW_WORK/cves-rpm.txt" ||
	fail "cves-rpm: $(head -1 "$KLPW_WORK/cves-rpm.txt")"
disable_lp $OLD
unload_mod $OLD
pass
