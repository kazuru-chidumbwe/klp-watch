#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# check-toolchain.sh: check that the build tools on this machine are the ones pinned in scripts/toolchain.env, and
# that rust-toolchain.toml agrees with it. Prints one line per tool; exits non-zero on the first mismatch.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/toolchain.env
fail() { echo "check-toolchain: $*" >&2; exit 1; }
grep -q "^channel = \"$RUST_STABLE\"$" rust-toolchain.toml ||
	fail "rust-toolchain.toml does not pin $RUST_STABLE (scripts/toolchain.env)"
s=$(rustc --version)
[[ $s == "rustc $RUST_STABLE "* ]] || fail "stable is $s, pinned $RUST_STABLE"
n=$(rustup run "$RUST_EBPF_NIGHTLY" rustc --version) || fail "toolchain $RUST_EBPF_NIGHTLY is not installed"
rustup component list --toolchain "$RUST_EBPF_NIGHTLY" --installed | grep -q '^rust-src' ||
	fail "$RUST_EBPF_NIGHTLY has no rust-src"
b=$(bpf-linker --version)
[[ $b == *" $BPF_LINKER_VERSION"* ]] || fail "bpf-linker is $b, pinned $BPF_LINKER_VERSION"
echo "stable    $s"
echo "eBPF      $n ($RUST_EBPF_NIGHTLY)"
echo "linker    $b"
