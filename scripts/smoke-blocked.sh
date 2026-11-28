#!/usr/bin/env bash
# Blocked-transition smoke test, with the kernel's own livepatch selftest modules:
# test_klp_callbacks_busy keeps a kworker sleeping in busymod_work_func, and
# test_klp_callbacks_demo patches that function, so the transition cannot complete until the
# worker is released. klp-watch must report the kworker as blocking, then an empty list once it
# is released, and the transition must complete.
#
#   MODDIR=/path/with/test_klp_callbacks_busy.ko+test_klp_callbacks_demo.ko scripts/smoke-blocked.sh [OUT]
#
# Build the two modules from tools/testing/selftests/livepatch/test_modules/ (lib/livepatch/ on
# kernels before 6.9) against your kernel's headers. Run it in a test VM only.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-/tmp/klp-watch-blocked.jsonl}
BIN=${BIN:-$HERE/../target/release/klp-watch}
MODDIR=${MODDIR:?set MODDIR to the directory with the two test modules}
LP=test_klp_callbacks_demo
P=/sys/kernel/livepatch/$LP
PARAM=/sys/module/test_klp_callbacks_busy/parameters/block_transition
HOLD=${HOLD:-6}
SUDO=$([ "$(id -u)" = 0 ] || echo sudo)

[ -x "$BIN" ] || { echo "no binary at $BIN; run cargo build --release" >&2; exit 1; }
[ ! -e "$P" ] || { echo "$LP is already loaded" >&2; exit 1; }

wait_for() {
  local n=$(( $1 * 10 )); shift
  until "$@"; do n=$((n - 1)); [ "$n" -gt 0 ] || return 1; sleep 0.1; done
}

# Stop klp-watch by its own PID, not sudo's: sudo 1.9.9 (Ubuntu 22.04) does not relay a signal
# sent from the script's own process group.
PIDD=$(mktemp -d)
$SUDO sh -c 'echo $$ >"$1"; shift; exec "$@"' sh "$PIDD/pid" "$BIN" --stacks >"$OUT" 2>"$OUT.err" &
W=$!
stop_watch() {
  local p; p=$(cat "$PIDD/pid" 2>/dev/null || true)
  if [ -n "$p" ]; then $SUDO kill -TERM "$p" 2>/dev/null || true; else $SUDO kill -TERM "$W" 2>/dev/null || true; fi
  wait "$W" 2>/dev/null || true
  rm -rf "$PIDD"
}
cleanup() {
  stop_watch
  [ -e "$PARAM" ] && echo 0 | $SUDO tee "$PARAM" >/dev/null || true
  [ -e "$P/enabled" ] && echo 0 | $SUDO tee "$P/enabled" >/dev/null || true
  wait_for 30 test ! -e "$P" || true
  for m in $LP test_klp_callbacks_busy; do grep -q "^$m " /proc/modules && $SUDO rmmod "$m" || true; done
}
trap cleanup EXIT

wait_for 20 sh -c "n=\$(grep -sc '\"event\":\"probe\"' '$OUT'); [ \"\${n:-0}\" -ge 9 ]" || { echo "klp-watch did not start" >&2; cat "$OUT.err" >&2; exit 1; }

$SUDO insmod "$MODDIR/test_klp_callbacks_busy.ko" block_transition=Y
sleep 1 # the worker is now asleep inside busymod_work_func
$SUDO insmod "$MODDIR/$LP.ko"
sleep "$HOLD"
[ "$(cat "$P/transition")" = 1 ] || { echo "the transition was not held up" >&2; exit 1; }

echo 0 | $SUDO tee "$PARAM" >/dev/null # release the worker
wait_for 30 grep -qx 0 "$P/transition" || { echo "transition did not complete after release" >&2; exit 1; }
sleep 1.5 # one poll after completion

echo 0 | $SUDO tee "$P/enabled" >/dev/null
wait_for 30 test ! -e "$P" || { echo "disable did not complete" >&2; exit 1; }
$SUDO rmmod "$LP" test_klp_callbacks_busy
sleep 1.5

stop_watch
trap - EXIT
python3 "$HERE/check_smoke.py" blocked "$OUT"
