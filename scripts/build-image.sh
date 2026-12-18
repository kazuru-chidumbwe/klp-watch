#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# build-image.sh: make the release build image from build/Containerfile and scripts/toolchain.env (only those two
# files are sent to the build) and print its name, klp-watch-build:<first 12 hex digits of the two files' SHA-256>,
# so a changed file gives a new name. Needs docker.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/toolchain.env
TAG=klp-watch-build:$(cat build/Containerfile scripts/toolchain.env | sha256sum | cut -c1-12)
if ! docker image inspect "$TAG" > /dev/null 2>&1; then
	C=$(mktemp -d); trap 'rm -rf "$C"' EXIT
	cp build/Containerfile scripts/toolchain.env "$C/"
	docker build -q -f "$C/Containerfile" --build-arg "UBUNTU_IMAGE=$UBUNTU_IMAGE" \
		--build-arg "UBUNTU_SNAPSHOT=$UBUNTU_SNAPSHOT" -t "$TAG" "$C" > /dev/null
fi
echo "$TAG"
