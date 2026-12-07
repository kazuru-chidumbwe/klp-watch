#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# ci-install-tools.sh: on a GitHub runner, install the release tools pinned in scripts/toolchain.env that rustup
# does not provide: musl-tools, bpf-linker (its prebuilt release binary) and nfpm (checked against its SHA-256).
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/toolchain.env
T=${RUNNER_TEMP:?run on a GitHub runner}
sudo apt-get install -y -qq musl-tools
curl -sSfL "https://github.com/aya-rs/bpf-linker/releases/download/v${BPF_LINKER_VERSION}/bpf-linker-x86_64-unknown-linux-musl.tar.zst" |
	tar --zstd -x -C "$T"
install -m 0755 "$(find "$T" -type f -name bpf-linker | head -1)" "$HOME/.cargo/bin/bpf-linker"
curl -sSfL -o "$T/nfpm.tar.gz" \
	"https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_Linux_x86_64.tar.gz"
echo "${NFPM_SHA256}  $T/nfpm.tar.gz" | sha256sum -c -
tar -C "$HOME/.cargo/bin" -xzf "$T/nfpm.tar.gz" nfpm
bpf-linker --version
nfpm --version | grep -i version
