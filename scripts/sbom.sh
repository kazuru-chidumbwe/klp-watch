#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# sbom.sh OUTDIR: CycloneDX software bills of materials (JSON) for the release binary, made with cargo-cyclonedx
# (version pinned in scripts/toolchain.env). Two files, because the binary holds two programs built separately:
#   klp-watch-VERSION.cdx.json        user space: klp-watch with klp-watch-core, klp-watch-common and their crates
#   klp-watch-VERSION-ebpf.cdx.json   the eBPF program embedded in it: klp-watch-ebpf and its crates
# Each lists every dependency, not only the direct ones. The release workflow attaches both to the release and
# attests them against the tarball. A BOM may carry a timestamp and a random serial number, so it is never put in the
# tarball and is not part of the byte-for-byte reproducible set in SHA256SUMS; its checksums go in SHA256SUMS-sbom.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$(mkdir -p "${1:?usage: sbom.sh OUTDIR}" && cd "$1" && pwd)
V=$(sed -n 's/^version = "\(.*\)"$/\1/p' klp-watch/Cargo.toml | head -1)
N=klpw-sbom

# cargo-cyclonedx writes one file beside each package's Cargo.toml; they are moved out at once.
cargo cyclonedx --format json --all --target x86_64-unknown-linux-musl --override-filename "$N" -q
trap 'find . -name "$N*.json" -not -path "./target/*" -delete' EXIT
take() {
	local f
	f=$(find "$1" -maxdepth 1 -name "$N*.json" | head -1)
	[ -n "$f" ] || { echo "sbom.sh: no BOM for $1" >&2; exit 1; }
	python3 - "$f" "$1" <<'EOF'
import json, sys
bom = json.load(open(sys.argv[1]))
assert bom.get("bomFormat") == "CycloneDX", "not a CycloneDX document"
n = len(bom.get("components", []))
assert n > 0, f"{sys.argv[2]}: no components"
print(f"{sys.argv[2]}: CycloneDX {bom.get('specVersion')}, {n} components")
EOF
	cp "$f" "$2"
}
take klp-watch "$OUT/klp-watch-$V.cdx.json"
take klp-watch-ebpf "$OUT/klp-watch-$V-ebpf.cdx.json"
(cd "$OUT" && sha256sum "klp-watch-$V.cdx.json" "klp-watch-$V-ebpf.cdx.json" > SHA256SUMS-sbom)
