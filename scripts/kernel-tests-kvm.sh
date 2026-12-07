#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The kernel suite (tests/kernel) in a throwaway KVM guest made by scripts/kvm-guest.sh.
#
#   kernel-tests-kvm.sh GUEST BIN OUT [run-tests.sh arguments...]
#
# Boots GUEST, copies in tests/kernel from this checkout and the klp-watch binary BIN (the static release binary,
# so it runs on every guest), runs run-tests.sh as root, and leaves the TAP output in OUT/tap.txt and the work
# directories under OUT. The test-module sources the guest fetched from git.kernel.org are kept in
# KLPW_HOST_CACHE (default ./kvm/test-sources) and copied into the next guest, so a later run needs no network for
# them. Exits with run-tests.sh's status: 0 only for fail:0 xpass:0.
set -uo pipefail
[ $# -ge 3 ] || { sed -n 4,12p "$0" | sed 's/^# \{0,1\}//'; exit 2; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GUEST=$1 BIN=$2 OUT=$3
shift 3
K=$ROOT/scripts/kvm-guest.sh
CACHE=${KLPW_HOST_CACHE:-$PWD/kvm/test-sources}
GC=/var/cache/klpw-test-sources
mkdir -p "$CACHE" "$OUT"
[ -x "$BIN" ] || { echo "kernel-tests-kvm.sh: $BIN is not an executable" >&2; exit 2; }

"$K" up "$GUEST" || exit 1
tar -C "$ROOT" -cf - tests/kernel | "$K" ssh "$GUEST" 'rm -rf kw && mkdir -p kw/bin && tar -C kw -xf -' || exit 1
"$K" ssh "$GUEST" 'cat > kw/bin/klp-watch && chmod 755 kw/bin/klp-watch' < "$BIN" || exit 1
tar -C "$CACHE" -cf - . | "$K" ssh "$GUEST" "sudo mkdir -p $GC && sudo tar -C $GC -xf -" || exit 1
commit=$(git -C "$ROOT" rev-parse --short HEAD 2> /dev/null || echo unknown)
args=$(printf ' %q' "$@")
"$K" ssh "$GUEST" "sudo KLPW_SOURCES_CACHE=$GC KLPW_HARNESS_COMMIT=$commit kw/tests/kernel/run-tests.sh \
	--bin kw/bin/klp-watch --keep --results /tmp/klpw-res$args" 2>&1 | tee "$OUT/tap.txt"
rc=${PIPESTATUS[0]}
"$K" ssh "$GUEST" 'sudo tar -C /tmp -cf - klpw-res klpw-res.modules.log 2> /dev/null' | tar -C "$OUT" -xf - 2> /dev/null
"$K" ssh "$GUEST" "sudo tar -C $GC -cf - ." | tar -C "$CACHE" -xf - 2> /dev/null
"$K" down "$GUEST"
echo "kernel-tests-kvm.sh: $GUEST exit $rc"
exit "$rc"
