#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# package.sh TARBALL OUTDIR: build the .deb and .rpm from a release tarball made by scripts/release.sh, so the
# packages carry exactly the released binary. Needs nfpm 2.x on PATH (or in $NFPM) and GNU tar.
#
# OUTDIR gets klp-watch_VERSION-1_amd64.deb, klp-watch-VERSION-1.x86_64.rpm and SHA256SUMS-packages. File times in
# the packages are the tarball's own (the release commit's time), so the same tarball gives the same packages.
set -euo pipefail
TAR=$(cd "$(dirname "${1:?usage: package.sh TARBALL OUTDIR}")" && pwd)/$(basename "$1")
OUT=$(mkdir -p "${2:?usage: package.sh TARBALL OUTDIR}" && cd "$2" && pwd)
PKG=$(cd "$(dirname "$0")/../packaging" && pwd)
NFPM=${NFPM:-nfpm}

N=$(basename "$TAR" .tar.gz)
V=${N#klp-watch-}
V=${V%-x86_64-linux}
[[ $V =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "package.sh: cannot read a version from $N" >&2; exit 1; }

S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
tar -C "$S" -xzf "$TAR"
[ -x "$S/$N/bin/klp-watch" ] || { echo "package.sh: $TAR has no bin/klp-watch" >&2; exit 1; }
# The release script stamps every entry with the release commit's time; reuse it for the packages.
SOURCE_DATE_EPOCH=$(stat -c %Y "$S/$N/bin/klp-watch")
export SOURCE_DATE_EPOCH
# nfpm does not expand variables in file paths, so the placeholders are filled in a copy of the config.
sed -e "s|\${KLPW_VERSION}|$V|g" -e "s|\${KLPW_ROOT}|$S/$N|g" -e "s|\${KLPW_PKG}|$PKG|g" \
	"$PKG/nfpm.yaml" > "$S/nfpm.yaml"
! grep -q '\${KLPW_' "$S/nfpm.yaml" || { echo "package.sh: unfilled placeholder in nfpm.yaml" >&2; exit 1; }

"$NFPM" package --config "$S/nfpm.yaml" --packager deb --target "$OUT/klp-watch_${V}-1_amd64.deb"
"$NFPM" package --config "$S/nfpm.yaml" --packager rpm --target "$OUT/klp-watch-${V}-1.x86_64.rpm"
(cd "$OUT" && sha256sum "klp-watch_${V}-1_amd64.deb" "klp-watch-${V}-1.x86_64.rpm" > SHA256SUMS-packages &&
	cat SHA256SUMS-packages)
