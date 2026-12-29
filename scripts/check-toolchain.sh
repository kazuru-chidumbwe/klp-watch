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
c=$("${KLPW_CLANG:-clang}" --version | head -1) || fail "clang is not installed"
[[ $c == *"clang version $CLANG_MAJOR."* ]] || fail "clang is $c, pinned major version $CLANG_MAJOR"
h=$(printf '#include <linux/types.h>\n#include <bpf/bpf_helpers.h>\n#include <bpf/libbpf_version.h>\nLIBBPF_MAJOR_VERSION.LIBBPF_MINOR_VERSION\n' |
	"${KLPW_CLANG:-clang}" -E -P -xc - 2> /dev/null | tail -1 | tr -d ' ') || fail "libbpf's headers are not installed"
[[ $h =~ ^[0-9]+\.[0-9]+$ ]] || fail "libbpf's headers are not installed"
echo "stable    $s"
echo "eBPF      $c, libbpf headers $h"
