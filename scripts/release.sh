#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# release.sh OUTDIR: build the release tarball for the version in klp-watch/Cargo.toml from a clean tree.
# Needs the toolchains pinned in scripts/toolchain.env (stable with the target x86_64-unknown-linux-musl, the
# eBPF nightly with rust-src, bpf-linker), readelf and GNU tar; scripts/check-toolchain.sh refuses any other.
#
# OUTDIR gets klp-watch-VERSION-x86_64-linux.tar.gz and SHA256SUMS. The tarball holds:
#   bin/klp-watch                    statically linked, so one file runs on every distribution
#   share/man/man1/klp-watch.1       built from the binary's --help texts (scripts/man.sh)
#   contrib/                         systemd units, logrotate, Prometheus rules, Grafana dashboard, Wazuh rules
#   doc/install.md, README.md, CHANGELOG.md, LICENSE-*
#   BUILDINFO                        the commit and the exact compilers and linker that built the binary
# The archive is reproducible: file times are the last commit's time, owners are root, entries are sorted, and no
# path of the build folder reaches the binary, so two builds of one commit in two folders give the same SHA256SUMS
# (CI checks this on every push, job "reproducible").
# The script refuses a dirty tree, a CHANGELOG without a section for the version, an install guide for another
# version, and a binary that is not static or reports another version.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$(mkdir -p "${1:?usage: release.sh OUTDIR}" && cd "$1" && pwd)
T=x86_64-unknown-linux-musl
V=$(sed -n 's/^version = "\(.*\)"$/\1/p' klp-watch/Cargo.toml | head -1)
N=klp-watch-$V-x86_64-linux

[ -z "$(git status --porcelain)" ] || { echo "release.sh: the tree is not clean" >&2; exit 1; }
grep -q "^## $V\( \|$\)" CHANGELOG.md || { echo "release.sh: CHANGELOG.md has no section for $V" >&2; exit 1; }
grep -q "^V=$V$" docs/install.md || { echo "release.sh: docs/install.md is not for $V" >&2; exit 1; }
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
# No path of this checkout or of the cargo home may reach the binary, so a build in another folder, or by another
# user, gives the same bytes (the eBPF object gets the same through trim-paths in klp-watch/build.rs).
export RUSTFLAGS="--remap-path-prefix=$PWD=/klp-watch --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
TOOLS=$(scripts/check-toolchain.sh)

cargo build --release --target "$T"
BIN=${CARGO_TARGET_DIR:-target}/$T/release/klp-watch
if readelf -lW "$BIN" | grep -q 'Requesting program interpreter'; then
	echo "release.sh: $BIN is dynamically linked" >&2; exit 1
fi
[ "$("$BIN" --version)" = "klp-watch $V" ] || { echo "release.sh: $BIN does not report $V" >&2; exit 1; }

S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
mkdir -p "$S/$N/bin" "$S/$N/share/man/man1" "$S/$N/doc"
install -m 0755 "$BIN" "$S/$N/bin/klp-watch"
scripts/man.sh "$BIN" > "$S/$N/share/man/man1/klp-watch.1"
cp -r contrib "$S/$N/"
cp docs/install.md "$S/$N/doc/"
cp README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE LICENSE-GPL2 "$S/$N/"
{
	echo "klp-watch $V"
	echo "commit    $(git rev-parse HEAD)"
	echo "$TOOLS"
} > "$S/$N/BUILDINFO"
find "$S/$N" -type d -exec chmod 0755 {} +
find "$S/$N" -type f ! -path "*/bin/*" -exec chmod 0644 {} +

tar -C "$S" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -cf - "$N" |
	gzip -n -9 > "$OUT/$N.tar.gz"
(cd "$OUT" && sha256sum "$N.tar.gz" > SHA256SUMS && cat SHA256SUMS)
