#!/usr/bin/env bash
# Smoke test: load the kernel's livepatch sample, wait for the transition, disable it, unload it,
# while klp-watch records. Fails unless the output shows enable, start and complete in order for
# both directions, sysfs agrees, and nothing was dropped.
#
#   MOD=/path/to/livepatch-sample.ko scripts/smoke.sh [OUT.jsonl]
#
# Run it in a test VM or lab machine, never on a production host.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-/tmp/klp-watch-smoke.jsonl}
BIN=${BIN:-$HERE/../target/release/klp-watch}
MOD=${MOD:?set MOD to the path of livepatch-sample.ko}
P=/sys/kernel/livepatch/livepatch_sample
SUDO=$([ "$(id -u)" = 0 ] || echo sudo)

[ -x "$BIN" ] || { echo "no binary at $BIN; run cargo build --release" >&2; exit 1; }
[ ! -e "$P" ] || { echo "livepatch_sample is already loaded" >&2; exit 1; }

wait_for() { # wait_for SECONDS COMMAND...: poll until the command succeeds
  local n=$(( $1 * 10 )); shift
  until "$@"; do n=$((n - 1)); [ "$n" -gt 0 ] || return 1; sleep 0.1; done
}

# Stop klp-watch by its own PID, not sudo's: sudo 1.9.9 (Ubuntu 22.04) does not relay a signal
# sent from the script's own process group.
PIDD=$(mktemp -d)
$SUDO sh -c 'echo $$ >"$1"; shift; exec "$@"' sh "$PIDD/pid" "$BIN" >"$OUT" 2>"$OUT.err" &
W=$!
stop_watch() {
  local p; p=$(cat "$PIDD/pid" 2>/dev/null || true)
  if [ -n "$p" ]; then $SUDO kill -TERM "$p" 2>/dev/null || true; else $SUDO kill -TERM "$W" 2>/dev/null || true; fi
  wait "$W" 2>/dev/null || true
  rm -rf "$PIDD"
}
cleanup() {
  stop_watch
  [ -e "$P/enabled" ] && echo 0 | $SUDO tee "$P/enabled" >/dev/null || true
  wait_for 30 test ! -e "$P" || true
  grep -q '^livepatch_sample ' /proc/modules && $SUDO rmmod livepatch_sample || true
}
trap cleanup EXIT

# klp-watch is ready once every probe has reported.
wait_for 20 sh -c "n=\$(grep -sc '\"event\":\"probe\"' '$OUT'); [ \"\${n:-0}\" -ge 9 ]" || { echo "klp-watch did not start" >&2; cat "$OUT.err" >&2; exit 1; }

$SUDO insmod "$MOD"
wait_for 30 grep -qx 0 "$P/transition" || { echo "enable transition did not complete" >&2; exit 1; }
grep -q "this has been live patched" /proc/cmdline || { echo "patched /proc/cmdline not seen" >&2; exit 1; }
sleep 1.5 # let one poll see the patch settled; a completion in a kworker triggers no later read

echo 0 | $SUDO tee "$P/enabled" >/dev/null
wait_for 30 test ! -e "$P" || { echo "disable transition did not complete" >&2; exit 1; }
$SUDO rmmod livepatch_sample
sleep 1.5 # let one poll see the patch gone

stop_watch
trap - EXIT
python3 "$HERE/check_smoke.py" sample "$OUT"
