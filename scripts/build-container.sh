#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Build the klp-watch image from a release tarball: scripts/build-container.sh TARBALL [TAG]. Uses podman or docker.
set -eu
tar=${1:?usage: build-container.sh klp-watch-VERSION-x86_64-linux.tar.gz [TAG]}
top=$(cd "$(dirname "$0")/.." && pwd)
v=$(basename "$tar" | sed -n 's/^klp-watch-\(.*\)-x86_64-linux\.tar\.gz$/\1/p')
[ -n "$v" ] || { echo "not a release tarball: $tar" >&2; exit 1; }
tag=${2:-klp-watch:$v}
engine=$(command -v podman || command -v docker) || { echo "podman or docker is needed" >&2; exit 1; }
ctx=$(mktemp -d); trap 'rm -rf "$ctx"' EXIT
tar -xzf "$tar" -C "$ctx" --strip-components=1
mv "$ctx/bin/klp-watch" "$ctx/klp-watch"; cp "$top"/LICENSE* "$ctx/"
"$engine" build -q -t "$tag" --label org.opencontainers.image.version="$v" --label org.opencontainers.image.licenses="MIT OR Apache-2.0" \
	--label org.opencontainers.image.source=https://github.com/kazuru-chidumbwe/klp-watch -f "$top/packaging/container/Containerfile" "$ctx"
"$engine" run --rm "$tag" --version
