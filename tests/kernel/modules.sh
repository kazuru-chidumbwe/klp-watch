#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# modules.sh DIR [TAG]: fetch the kernel's livepatch test modules for TAG and build them against the running
# kernel's headers into DIR. The sources are GPL-2.0 and come from git.kernel.org at test time; none is kept in
# this repository. One module of our own is built with them: klpw_fail.c (a live patch whose target symbol does
# not exist). TAG defaults to the running kernel's release series (5.15.0-204-generic -> v5.15), so the
# modules match the livepatch API of the kernel they load into. Writes DIR/SOURCES (tag, URL, sha256 of every
# source) so a run records exactly what it loaded.
set -euo pipefail

DIR=${1:?usage: modules.sh DIR [TAG]}
rel=$(uname -r)
ma=${rel%%.*}; rest=${rel#*.}; mi=${rest%%[.-]*}
TAG=${2:-v$ma.$mi}
BASE="https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain"
KDIR=/lib/modules/$rel/build
MODS="test_klp_livepatch test_klp_atomic_replace test_klp_callbacks_demo test_klp_callbacks_busy test_klp_callbacks_mod"
HERE=$(cd "$(dirname "$0")" && pwd)

[ -d "$KDIR" ] || { echo "modules.sh: no kernel headers at $KDIR" >&2; exit 1; }
mkdir -p "$DIR"; cd "$DIR"
rm -f ./*.c ./*.ko ./*.o ./*.mod* Module.symvers modules.order Kbuild SOURCES

# get PATH FILE: retried, because a failed download must never read as a missing module.
get() {
	local i
	for i in 1 2 3 4 5; do
		curl -fsS --max-time 30 -o "$2" "$BASE/$1?h=$TAG" && return 0
		sleep $((i * 2))
	done
	return 1
}
for m in $MODS; do
	# The test modules moved from lib/livepatch to the selftests in Linux 6.9.
	get "tools/testing/selftests/livepatch/test_modules/$m.c" "$m.c" 2>/dev/null ||
		get "lib/livepatch/$m.c" "$m.c" ||
		{ echo "modules.sh: $m.c not found at $TAG" >&2; exit 1; }
	grep -q MODULE_LICENSE "$m.c" || { echo "modules.sh: $m.c is not a module source" >&2; exit 1; }
done
cp "$HERE/klpw_fail.c" .
MODS="$MODS klpw_fail"
echo "obj-m := $(for m in $MODS; do printf '%s.o ' "$m"; done)" > Kbuild
make -s -C "$KDIR" M="$PWD" modules > build.log 2>&1 || { tail -30 build.log >&2; exit 1; }

# Right inputs: every module built for this kernel, the live patches marked as such.
for m in $MODS; do
	[ "$(modinfo -F vermagic "$m.ko" | cut -d' ' -f1)" = "$rel" ] || { echo "modules.sh: $m.ko vermagic" >&2; exit 1; }
done
for m in test_klp_livepatch test_klp_atomic_replace test_klp_callbacks_demo klpw_fail; do
	[ "$(modinfo -F livepatch "$m.ko")" = Y ] || { echo "modules.sh: $m.ko is not a live patch" >&2; exit 1; }
done
{
	echo "tag $TAG"
	echo "base $BASE"
	echo "kernel $rel"
	sha256sum ./*.c
} > SOURCES
echo "modules.sh: built $MODS for $rel from $TAG"
