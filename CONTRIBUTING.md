# Contributing to klp-watch

Thank you for helping. Bug reports, results from kernels we have not tested, and changes are all welcome. Security
problems go through [`SECURITY.md`](SECURITY.md), not the issue tracker.

## Reporting a bug

Please include:

- `klp-watch --version`, `uname -r` and the distribution;
- the output of `klp-watch doctor` (or `klp-watch doctor --json`);
- the command you ran, what it printed, and what you expected.

## Reporting a kernel result

A kernel where klp-watch works, or does not, is useful even without a fix. Open an issue with the kernel version,
the distribution and the `klp-watch doctor` output. Tested kernels are listed in [`docs/results.md`](docs/results.md).

## Building

See [Build](README.md#build) in the README: the Rust toolchains and bpf-linker pinned in `scripts/toolchain.env`.
Releases are built by `.github/workflows/release.yml` from a tag, with exactly those tools; each tarball names them
in its `BUILDINFO` file.

## Before you send a change

```bash
. scripts/toolchain.env && cargo "+$RUST_EBPF_NIGHTLY" fmt --all            # the pinned nightly; rustfmt.toml uses nightly options
cargo clippy --workspace --exclude klp-watch-ebpf --all-targets -- -D warnings
cargo test -p klp-watch-core -p klp-watch-common                            # no root
```

If the change touches the eBPF programs, the agent or the trace, also run the kernel scripts in `scripts/` (listed
under [Tests](README.md#tests)) and say in the pull request which kernels you ran them on. They load live patch
modules, so run them in a test VM, never on a host you care about.

A new check, alert or finding comes with a test that fails without the change. CI runs the format check, the tests
and a release build on every push and pull request.

## Pull requests

- One change per pull request, kept small.
- A plain commit message: what changed and why.
- When behaviour changes, update the README and the `Unreleased` section of [`CHANGELOG.md`](CHANGELOG.md); when the
  tested kernels change, update `docs/results.md`.

## Licence

By sending a change you agree that it is licensed as the project is: MIT or Apache-2.0 for user space, and MIT or
GPL-2.0 for the eBPF program (`klp-watch-ebpf`).
