# Contributing to klp-watch

Thank you for helping. Bug reports, results from kernels we have not tested, and changes are all welcome. Security
problems go through [`SECURITY.md`](SECURITY.md), not the issue tracker.

## Reporting a bug

Please include:

- `klp-watch --version`, `uname -r` and the distribution;
- the output of `klp-watch doctor` (or `klp-watch doctor --json`);
- the command you ran, what it printed, and what you expected.

## Contributing a kernel result

A kernel where klp-watch works, or does not, is useful even without a fix. Tested kernels are listed in
[`docs/results.md`](docs/results.md). The smallest report is an issue with `uname -r`, the distribution and the
output of `klp-watch doctor --json`.

The most useful report is the kernel suite on that kernel. It loads live patch modules, so run it in a throwaway
virtual machine with the kernel's headers installed, never on a host you care about:

```bash
cargo build --release
sudo tests/kernel/run-tests.sh --keep --results /var/tmp/klpw-results 2>&1 | tee kernel-suite.tap
```

`tests/kernel/modules.sh` fetches the kernel's own livepatch test modules from git.kernel.org for your kernel's
release series and builds them; [`tests/kernel/README.md`](tests/kernel/README.md) says what each test checks and
why time sync should be off. Open an issue with `kernel-suite.tap` (its last line is the summary), the `SOURCES`
file of the modules it built, `klp-watch doctor --json`, and the distribution. A failing test is a result too: say
which, and attach its folder under `/var/tmp/klpw-results/<mode>/<test>`, which holds the kernel log and
klp-watch's output for that test (`--keep` keeps the folders of passing tests as well).

## Contributing a kernel fixture

The unit tests read real kernel state, recorded once on a lab guest, so they run anywhere without root. A fixture
from a kernel that lays out `/sys/kernel/livepatch` differently (a new attribute, a missing one) keeps `status`
honest on that kernel. Two kinds exist, both under `klp-watch-core/tests/fixtures/`:

- **A sysfs capture** (`<release>-<kernel>-<state>.txt`, the release by its code name, as in
  `trixie-6.12-B.txt`): every entry under `/sys/kernel/livepatch`, one per line, as `D <mode> <path>` for a
  folder, `F <mode> <path> = <value>|` for a file, and `F <mode> <path> ! <error>` for a file that cannot be read.
  With one or more live patches loaded (in a test VM), as root:

  ```bash
  find /sys/kernel/livepatch -mindepth 1 | sort | while read -r p; do
    m=$(stat -c %a "$p")
    if [ -d "$p" ]; then echo "D $m $p"
    elif v=$(cat "$p" 2>&1); then echo "F $m $p = $(printf %s "$v" | tr '\n' '|')|"
    else echo "F $m $p ! ${v##*: }"; fi
  done > trixie-6.12-B.txt
  ```

  Then add a test in `klp-watch-core/src/status.rs` next to `kernel_6_12_mid_transition`, which loads its capture
  with `from_capture`, and assert what `status` must report for that state.
- **An agent run** (`agent-<distribution>/`): the JSON log, the agent's standard output and its metrics file from
  `scripts/check-agent.sh` on a fresh boot (`events.jsonl`, `stdout.txt`, `kw.prom`). Add a `Run` to
  `klp-watch-core/tests/replay.rs`; the replay test feeds the logged kernel events through the code again and
  checks that it decides what the agent printed and exported.

Name the kernel and distribution in the pull request, and say how the state was reached (which modules were
loaded and what was held).

## Building

See [Build](README.md#build) in the README: stable Rust, clang and libbpf's headers, with the versions releases use pinned in `scripts/toolchain.env`.
Releases are built by `.github/workflows/release.yml` from a tag, with exactly those tools; each tarball names them
in its `BUILDINFO` file.

## Before you send a change

```bash
. scripts/toolchain.env && cargo "+$RUST_FMT_NIGHTLY" fmt --all             # the pinned nightly; rustfmt.toml uses nightly options
cargo clippy --workspace --all-targets -- -D warnings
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
GPL-2.0 for the eBPF programs (`klp-watch/src/bpf`).
