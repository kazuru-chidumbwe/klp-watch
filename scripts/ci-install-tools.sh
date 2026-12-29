#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# ci-install-tools.sh: on a GitHub runner, install the release tools pinned in scripts/toolchain.env that rustup
# does not provide: musl-tools, clang and libbpf's headers, and nfpm (checked against its SHA-256).
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/toolchain.env
T=${RUNNER_TEMP:?run on a GitHub runner}
sudo apt-get update -qq
sudo apt-get install -y -qq musl-tools "clang-$CLANG_MAJOR" clang libbpf-dev
curl -sSfL -o "$T/nfpm.tar.gz" \
	"https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz"
echo "${NFPM_SHA256}  $T/nfpm.tar.gz" | sha256sum -c -
tar -C "$HOME/.cargo/bin" -xzf "$T/nfpm.tar.gz" nfpm
clang --version | head -1
nfpm --version | grep -i version
