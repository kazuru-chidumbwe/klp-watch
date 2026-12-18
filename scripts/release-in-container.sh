#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# release-in-container.sh OUTDIR: scripts/release.sh inside the release build image (scripts/build-image.sh), as the
# calling user, with a fresh cargo home and target folder inside the container. Needs docker and network access
# for the crates of Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$(mkdir -p "${1:?usage: release-in-container.sh OUTDIR}" && cd "$1" && pwd)
IMG=$(scripts/build-image.sh)
docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/tmp/cargo -e CARGO_TARGET_DIR=/tmp/target \
	-v "$PWD:/src" -v "$OUT:/out" -w /src "$IMG" scripts/release.sh /out
