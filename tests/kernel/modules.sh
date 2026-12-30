#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# modules.sh DIR [TAG]: fetch the kernel's livepatch test modules for TAG and build them against the running
# kernel's headers into DIR. The sources are GPL-2.0 and come from git.kernel.org at test time; none is kept in
# this repository. Three modules of our own are built with them: klpw_fail.c (a live patch whose target symbol does
# not exist), klpw_slow.c (a live patch whose init waits before it enables its patch) and klpw_flap.c (a live patch whose
# enable sleeps and wakes many times). TAG defaults to the running kernel's release series (5.15.0-204-generic -> v5.15), so the
# modules match the livepatch API of the kernel they load into. Writes DIR/SOURCES (tag, URL, sha256 of every
# source, and whether it was fetched or taken from the cache) so a run records exactly what it loaded.
#
# Fetched sources are kept per tag in KLPW_SOURCES_CACHE (default ~/.cache/klpw-test-sources), outside the
# repository, each with the sha256 it had when fetched; a cached file is used only while it still has that sum.
# A path the tag does not have (HTTP 404) is remembered too. A tag names fixed content, so the cache never needs
# refreshing. KLPW_SOURCES_BASE overrides the server.
set -euo pipefail

DIR=${1:?usage: modules.sh DIR [TAG]}
rel=$(uname -r)
ma=${rel%%.*}; rest=${rel#*.}; mi=${rest%%[.-]*}
TAG=${2:-v$ma.$mi}
BASE=${KLPW_SOURCES_BASE:-https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain}
CACHE=${KLPW_SOURCES_CACHE:-$HOME/.cache/klpw-test-sources}/$TAG
KDIR=/lib/modules/$rel/build
MODS="test_klp_livepatch test_klp_atomic_replace test_klp_callbacks_demo test_klp_callbacks_busy test_klp_callbacks_mod"
HERE=$(cd "$(dirname "$0")" && pwd)

[ -d "$KDIR" ] || { echo "modules.sh: no kernel headers at $KDIR" >&2; exit 1; }
mkdir -p "$DIR"; cd "$DIR"
rm -f ./*.c ./*.ko ./*.o ./*.mod* Module.symvers modules.order Kbuild SOURCES ./*.err
FROM=""

# fetch PATH FILE: 0 fetched, 2 the path is not in TAG (HTTP 404), 1 could not fetch after about five minutes of
# retries (no connection, timeout or a server error); LAST then says why. A missing path is never retried and a
# failed download never reads as a missing path.
LAST=""
fetch() {
	local i rc code wait=5
	for i in 1 2 3 4 5 6 7 8; do
		rc=0
		code=$(curl -sS --max-time 30 -o "$2" -w '%{http_code}' "$BASE/$1?h=$TAG" 2> "$2.err") || rc=$?
		if [ $rc = 0 ] && [ "$code" = 200 ]; then rm -f "$2.err"; return 0; fi
		if [ $rc = 0 ] && [ "$code" = 404 ]; then rm -f "$2" "$2.err"; return 2; fi
		LAST="curl exit $rc, HTTP ${code:-none}: $(tr '\n' ' ' < "$2.err" | cut -c1-160)"
		rm -f "$2"
		[ $i = 8 ] && break
		sleep $wait
		wait=$((wait * 2 > 60 ? 60 : wait * 2))
	done
	rm -f "$2.err"
	return 1
}

# source PATH FILE: from the cache while its sum holds, else fetched and cached. Same return codes as fetch.
source_file() {
	local key=${1//\//_} rc=0
	if [ -f "$CACHE/$key" ] && [ -f "$CACHE/$key.sha256" ] &&
		[ "$(sha256sum < "$CACHE/$key" | cut -d' ' -f1)" = "$(cat "$CACHE/$key.sha256")" ]; then
		cp "$CACHE/$key" "$2"; FROM="$FROM $2:cache"; return 0
	fi
	[ -f "$CACHE/$key.absent" ] && return 2
	fetch "$1" "$2" || rc=$?
	if [ $rc = 2 ]; then mkdir -p "$CACHE" && : > "$CACHE/$key.absent" || true; fi
	[ $rc = 0 ] || return $rc
	mkdir -p "$CACHE" && cp "$2" "$CACHE/$key.tmp" && sha256sum < "$2" | cut -d' ' -f1 > "$CACHE/$key.sha256" &&
		mv "$CACHE/$key.tmp" "$CACHE/$key" || echo "modules.sh: could not write the cache at $CACHE (continuing)" >&2
	FROM="$FROM $2:fetched"
	return 0
}

for m in $MODS; do
	found=""
	# The test modules moved from lib/livepatch to the selftests in Linux 6.9.
	for p in "tools/testing/selftests/livepatch/test_modules/$m.c" "lib/livepatch/$m.c"; do
		rc=0; source_file "$p" "$m.c" || rc=$?
		if [ $rc = 0 ]; then found=$p; break; fi
		if [ $rc = 1 ]; then
			echo "modules.sh: could not fetch $p at $TAG from $BASE ($LAST)" >&2; exit 1
		fi
	done
	[ -n "$found" ] || { echo "modules.sh: $m.c is not at $TAG (neither the selftests nor lib/livepatch)" >&2; exit 1; }
	grep -q MODULE_LICENSE "$m.c" || { echo "modules.sh: $m.c is not a module source" >&2; exit 1; }
done
cp "$HERE/klpw_fail.c" "$HERE/klpw_slow.c" "$HERE/klpw_flap.c" .
MODS="$MODS klpw_fail klpw_slow klpw_flap"
echo "obj-m := $(for m in $MODS; do printf '%s.o ' "$m"; done)" > Kbuild
make -s -C "$KDIR" M="$PWD" modules > build.log 2>&1 || { tail -30 build.log >&2; exit 1; }

# Right inputs: every module built for this kernel, the live patches marked as such.
for m in $MODS; do
	[ "$(modinfo -F vermagic "$m.ko" | cut -d' ' -f1)" = "$rel" ] || { echo "modules.sh: $m.ko vermagic" >&2; exit 1; }
done
for m in test_klp_livepatch test_klp_atomic_replace test_klp_callbacks_demo klpw_fail klpw_slow klpw_flap; do
	[ "$(modinfo -F livepatch "$m.ko")" = Y ] || { echo "modules.sh: $m.ko is not a live patch" >&2; exit 1; }
done
{
	echo "tag $TAG"
	echo "base $BASE"
	echo "kernel $rel"
	echo "from$FROM"
	sha256sum ./*.c
} > SOURCES
echo "modules.sh: built $MODS for $rel from $TAG"
