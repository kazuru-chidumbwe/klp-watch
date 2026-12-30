# Changelog

## 0.5.0 (unreleased)

- `klp-watch cves` (new): the CVEs the live patches on this host are said to fix, and for each whether its patch is in
  force: enabled, with its transition completed. The list is the packager's, from the changelogs of the RPM packages
  that installed the modules, or yours, from a mapping file; the state is the kernel's. It needs no root and no eBPF.
  Exit status 0 when every listed CVE has a patch in force, 1 when one has none, 3 when nothing lists any.
  When an upgrade was withdrawn and the earlier version still runs, its CVEs are taken from the newer package's
  changelog, up to that version.
  See `docs/cves.md`.
- The eBPF programs are written in C (`klp-watch/src/bpf`) and built with clang and libbpf's headers. Building klp-watch
  no longer needs a nightly Rust toolchain, `rust-src` or bpf-linker. The programs, their maps and what they report are
  unchanged: the new kernel test `test-two-builds` runs this build and the 0.4.6 binary on the same transitions and
  compares every event, thread, argument and count, and each holder the kernel names. The release SBOM is now one file,
  because the eBPF programs use no crates.
- The stack of the thread that is enabling a patch is no longer read. klp-watch's return probe on `klp_enable_patch`
  is on that thread's stack for the whole call, and the thread sleeps and wakes in it. Since 0.4.3 the stack was read
  only when the thread's state was not running, but it could start running between the two reads, which trips the
  kernel warning in `rethook_find_ret_addr` (Linux 5.17 to 6.x and RHEL 9's 5.14, whose kernel carries the same code)
  and panics a host with `panic_on_warn` set. Seen once in 50 boots with a vendor patch on Ubuntu 24.04, whose enable
  took half a second. The probe events that wait are now read before any stack is. A thread caught in the same instant
  inside another function with a return probe can still trip the warning. klp-watch's two others are on functions that
  handle one task and do not sleep; another tool may probe one that does.
- A container image of the release binary: `scripts/build-container.sh` makes it from the release tarball, so it runs the
  same bytes as the packages. See `docs/container.md`.

## 0.4.6 (2026-12-18)

- `replaced`: a cumulative patch whose whole transition fell between two status rounds no longer reports that it
  returned nothing. A round that read the patch just created, before its transition began, saw its no-op functions;
  the next round saw it enabled with the no-ops discarded, and the agent took the shorter list for a patch being
  freed and kept the old one. This caused every test-replaced failure the kernel suite showed at 0.4.4 and 0.4.5
  (twice on mainline 6.18.68, twice on Ubuntu 22.04): in each, the round before the report had read the new patch not
  yet enabled. A patch that became enabled between two rounds now keeps the list read last.
- Known limits. When a held transition ends and its reverse starts at once, a scan that falls within the
  first tens of milliseconds can list tasks under the old target (`blocked`), as in every release since 0.4.2. `doctor`
  says that BTF is not needed; the switch counts and, without the sysfs `replace` attribute, the `replaced` record
  need it.

## 0.4.5 (2026-12-18)

- `replaced`: a cumulative patch whose transition ended while the agent read it no longer reports that it returned
  nothing. The agent read a patch's functions before its `enabled` and `transition` flags. The kernel discards the
  patch's no-op functions, which carry the names of the functions it returns, before it clears the flag, so a read
  that spanned the end of the transition saw the patch settled with its no-ops still there, and `returned` came out
  empty. With the agent paused for 400 ms between the two reads, test-replaced failed 25 times in 30 on mainline
  6.18.68. The flags are now read first.

- Release builds: a release is built only inside an image made from the new `build/Containerfile` and
  `scripts/toolchain.env` (`scripts/build-image.sh`, `scripts/release-in-container.sh`), which pins the Ubuntu 24.04
  base by digest, the C compiler, linker and musl by an Ubuntu archive snapshot, and rustup-init and bpf-linker by
  checksum. The C toolchain reaches the static binary: two builds of 0.4.4 from one commit with the same Rust
  toolchains, one on an Ubuntu 22.04 base and one on 24.04, differed. `release.sh` refuses to run outside the image,
  and BUILDINFO names the image, the C compiler and the linker. The release workflow and the CI job "reproducible"
  build in the image.

## 0.4.4 (2026-12-18)

- Transition counts: each `transition` record now carries the verdict and switch counts as they stood when that
  transition closed. The eBPF program copies them at the closing step (`klp_complete_transition`,
  `klp_reverse_transition`, `klp_cancel_transition`) into a small map keyed by the step, and user space reads that
  copy. Before, user space read the running totals when it drained the step, so when a second transition closed
  before the agent drained the first, the first got both transitions' counts and the second none (seen on mainline
  7.3.9 and Debian 13's 6.12.122 in the kernel suite's test-metrics). The counts are now shared by all CPUs and added
  atomically instead of one set per CPU; a close whose copy is gone reports no counts rather than another's.

- Kernel tests: the oracle also reads the two stack verdicts in the form mainline kernels before 5.16 print
  them, from `klp_check_stack` ("has an unreliable stack", "is sleeping on function"), so the hold checks can judge
  a stock 5.10 to 5.15 kernel. Five new self-test cases (91 in all); three of them fail with the old pattern.

## 0.4.3 (2026-12-17)

- New record `transition`: one line for each transition that ends, after the step that ended it, with its target,
  result and duration; with eBPF also `passes`, the calls of `klp_try_complete_transition` while it ran, and `checks`,
  the kernel's verdicts on tasks during it (switched, running, unreliable stack, sleeping on a function the
  transition changes, other). The verdicts come from a new count of every return of `klp_check_and_switch_task`,
  kept by the hold probe, and the record of each step that closes a transition carries the cumulative count.
- New agent metrics: `klp_watch_transition_passes`, a histogram of passes per transition by target and result (eBPF
  only), and `klp_watch_task_checks_total{verdict}`, the kernel's checks of tasks by verdict (eBPF with the hold
  probes).
- `klp_watch_transition_duration_seconds` gains a 15 s bucket, the interval of the kernel's fake signal to tasks
  that still hold a transition.
- `klp-watch status --json` lists each object's `<function>,<sympos>` entries (`function_entries`). New record
  `replaced`: when patches leave sysfs while a newer cumulative patch is present, the agent names the patches it
  replaced and the functions they changed that it does not, which the replacement returned to their original code.
  With eBPF this works on any kernel with BTF: the probe on `klp_enable_patch` reads the patch's `replace` flag,
  which its `klp` record now carries (`replace`). Without eBPF it needs the sysfs `replace` attribute (Linux 6.11).
  A round that reads sysfs while the kernel frees a replaced patch, or that reads the cumulative patch still in
  transition with the replaced patches already gone, does not set the returned functions: the patch keeps its
  functions from the round before, and the record waits one round.
- How each task was switched: `checks` in the `transition` record and in the records of closing steps gains
  `switches`, with `check` (the kernel's stack check in a pass over the tasks), `self` (the stack check on the task
  itself, from the scheduler, Linux 6.4 and later), `exit` (no stack check, as the task left the kernel or went
  idle) and `forced`; new agent metric `klp_watch_task_switches_total{route}`. Two new probes on
  `klp_update_patch_state` read a task's patch state before and after the call and count only real switches; the
  hold probe splits the stack check's switches by whether the task was the one running. They need the hold probes
  and the offset of `task_struct.patch_state` from BTF. A forcing thread that is itself still to be switched counts
  as `exit`, not `forced`. The idle tasks, which share thread id 0, are told apart by CPU, so two CPUs leaving idle
  at once do not count a `forced` switch.
- The livepatching tree for Linux 7.5 removes the `replace` and `stack_order` sysfs attributes and the
  `replace` member of `struct klp_patch`. Both attributes were already read as optional: `status` prints
  `replace -`, leaves out the stack order and exports no `klp_watch_patch_replace` series, whose help text now
  says so; a test covers the layout. Without the member in BTF the agent warns at start and the `klp` record of an
  enable carries `replace` -1, so no `replaced` record is written on such a kernel.
- The stack of a running task is no longer read (`--stacks`, the BPF trampoline check and the stack read for an
  inferred reason). On Linux 5.17 to 6.x, reading a running task's stack while it is inside a function with a
  return probe trips a kernel warning in `rethook_find_ret_addr`, which taints the kernel and panics a host with
  `panic_on_warn` set; the agent's own return probes made this happen during a transition (the loader inside
  `klp_enable_patch`). The scheduler state is read just before the stack, so a task that starts running between
  the two reads can still be read. Also in 0.4.2 and earlier releases that read stacks.
- Known limit: when a held transition completes and its reverse starts at once, a scan of the tasks that falls
  within the first tens of milliseconds of the reverse can list tasks under the old target (`blocked`), because
  sysfs still reads `enabled 1 transition 1`. Also in 0.4.2.

## 0.4.2 (2026-12-16)

- New alert `trampoline-on-stack` and record `trampoline`: when a patch starts a transition, the tasks asleep
  under a BPF fexit or fmod_ret trampoline, and the function traced, once for each transition. Where
  `/proc/kallsyms` lists BPF symbols, stacks are read only when it lists a trampoline; a hardened JIT (RHEL 9)
  lists none, so there every stack is read at each change. On x86-64 before Linux 6.19 such a task holds every
  transition (ORC unwinder), or the kernel's check misses the caller of the traced function, so a transition can
  complete while that caller runs code the patch replaces (frame-pointer unwinder, as in Ubuntu 22.04 and 24.04).
  `doctor` names the effect for the running kernel as the `bpf-trampoline` quirk.
- The agent's scan pacer keeps only the tasks not yet in the target state. It kept every thread, and the list it
  hands out between scans is copied at each status round and poll. With 64,000 threads on a 2-vCPU guest, the agent used
  16 to 22% of one CPU during a held transition; it now uses 11 to 13%, the 10% the pacing allows and its own idle cost.
- Without the kernel's reason (no eBPF, no BTF, or before the kernel's next try), the reason a task holds a
  transition is inferred from its stack, read for each holding task, and no longer from the wait channel alone
  unless `--stacks` was given. The wait channel names only the innermost function, so a task asleep in a function
  called from a changed one was reported as `unknown`: in the 0.4.1 kernel tests this was every inferred reason
  for the busy kworker. The stack is still printed only with `--stacks`.
- Kernel tests: `test-enable-busy`, a second patch loaded while a transition is held, which the kernel refuses
  with -EBUSY without a log line. The oracle's self-test has 86 cases, and the blocked-task note counts how often
  an inferred reason names the function the kernel found.
- Kernel tests: the clock calibration takes a mark's kernel log time at the start of its write, where printk
  stores the record, not at the middle. Where a console prints the line, the write takes about 2.3 ms (the
  Debian 12 and 13 guests), and the midpoint put every kernel line about 1.2 ms late, which the timing results
  showed as Debian's larger gaps. Recomputed from saved runs, Debian's worst gap per test falls from 0.68 and
  0.77 ms to 0.08 and 0.04 ms; the other kernels move by microseconds. Tests only.
- Tests: mutation testing of the core library with cargo-mutants 27.1.0. Of 762 mutants, 718 are caught by the
  unit tests (716 fail a test, 2 time out), 42 do not build, and 2 survive; neither can change behaviour, since the
  tracker's stored report always belongs to the transition that is open. 16 tests were added for the 51 that
  survived the first run; one clock calculation moved into its own function so it can be tested. Tests only.
- CI: a native aarch64 build (static, musl) with the unit tests, on GitHub's arm64 runners. No arm64 binary is
  released until the kernel suite runs on an arm64 kernel.
- Kernel tests: each test starts from an empty results folder. When `--results` named a folder used before,
  a test that had failed there kept its clock marks, and the next run calibrated the clocks with marks from an
  earlier boot, so it could report a drift that never happened and decline to judge timing. Tests only; the
  program is unchanged.

## 0.4.1 (2026-12-08)

- The release workflow names the repository when it creates the draft release. In 0.4.0 it ran
  `gh release create` outside the checkout, where that failed, so the v0.4.0 tag has no release files. The program
  is the same as in 0.4.0 apart from its version number.
- The .rpm names a fixed build host (`klp-watch`) instead of the build machine's host name, so it too is byte for
  byte the same wherever it is built, as the tarball and the .deb already were.

## 0.4.0 (2026-12-08)

- Blocked-task records say why each task holds the transition: running, sleeping in a function the transition
  changes (named), an unreliable stack (only the kernel can say this), or unknown. With eBPF the reason is the
  kernel's own verdict from its last attempt to switch the task (`klp_check_and_switch_task`); without it, it is
  inferred from `/proc` and marked `"source":"inferred"`.
- Packages: a .deb and an .rpm built from the release tarball, installed, run and removed in Debian 12 and 13,
  Ubuntu 22.04 and 24.04, Rocky Linux 9 and openSUSE Leap 15.6 by CI on every change. Removing a package leaves
  only data behind (the JSON log and the metrics file): it owns its folders and removes `/run/klp-watch`.
  `docs/install.md` shows how to move a tarball install's units over to the package.
- Releases are built by GitHub Actions from a tag, as a draft, with the toolchains pinned in
  `scripts/toolchain.env` (Rust 1.100.1, nightly-2026-11-28 for the eBPF object, bpf-linker 0.13.0). The tarball
  carries a `BUILDINFO` file naming the commit and the exact compilers. Two builds of one commit in two different
  folders give identical files; CI checks this on every push.
- The kernel suite runs in GitHub's checks, in KVM guests made from the distributions' cloud images
  (`scripts/kvm-guest.sh`, `scripts/kernel-tests-kvm.sh`): Ubuntu 24.04 and five tests on every push, all seven
  guests and every test nightly and on tags.
- Each release file has a GitHub build provenance attestation (`gh attestation verify`), and the release has
  CycloneDX SBOMs for user space and for the eBPF program, attested against the tarball.
- The agent exports every alert code at 0 from its start, so the first alert of a kind shows in `increase()` and
  on the dashboard's "Alerts by code".
- With eBPF, the agent dates a transition from the kernel's start of it, not from its own first sight of it.
  `status` reads the agent's clock when the agent saved it in the last 120 s (`--agent-state`), so both report the
  same age.
- The kernel's reason a task holds a transition is no longer dropped when it came before klp-watch first saw the
  transition. When klp-watch starts in the middle of a held transition, the `blocked` line is printed once more as
  soon as the kernel's reason arrives.
- A sendmail that hangs is stopped after 30 s, so a stuck mail relay never leaves a process behind (webhooks were
  already given up after 15 s).
- A patch removed while sysfs was being read is left out of that reading, in the agent and in `status`, instead of
  being reported for one round with its state unknown.
- `klp-watch agent --notify-test` sends one test message to every webhook and mail target and exits 0 only when
  each accepted it, so notifications can be checked before the first real alert.
- docs/install.md covers the .deb and .rpm as well as the tarball, and ends with a checklist of what a working setup
  shows: doctor, the running agent, the metrics, the Prometheus rules, a test notification and Wazuh.
- ROADMAP.md says what stays stable from this release on: exit statuses, metric and label names, JSON event
  kinds, fields and alert codes, and command-line options; any rename or removal is announced a minor release ahead.
- CONTRIBUTING.md says how to contribute a kernel result (the kernel suite on a new kernel) and a kernel fixture
  (a sysfs capture or an agent run) for the unit tests.
- Dashboard: "Alerts by code" is a bar gauge of the alerts raised in the selected range, so one alert reads 1;
  as a time series of increase() over overlapping windows it drew one alert as several bars about 1.1 high. The
  counts of failed enables, forced transitions and transitions by result are rounded the same way, so a stat
  turns red at its first event.
- New kernel tests for conditions that must not break klp-watch: notification endpoints that hang
  (`test-notify-hang`), no readable kernel BTF (`test-no-btf`), tasks that exit while they are read
  (`test-task-churn`), and patches that come and go while sysfs is read (`test-sysfs-churn`).

## 0.3.1 (2026-12-06)

- Fix: a status round that ran while a live patch module was still loading reported it as `module-without-patch`
  for one round. The kernel shows a module in `/sys/module` with taint K before its init runs, and a live patch
  module creates its patch directory from that init, so for that moment the module has no patch yet without having
  lost one. It was seen at boot with a vendor live patch on Ubuntu 6.8.0-136, in 1 of 10 boots. A module whose
  `/sys/module/<name>/initstate` reads `coming` or `going` is no longer counted as loaded; a disabled patch whose
  module stays loaded is reported as before. New kernel test `test-module-loading`, with a test module of our own,
  `klpw_slow`, that waits in its init.
- Kernel tests: three waits (a module's `initstate`, its `refcnt`, and the pending-tasks gauge in `test-metrics`)
  read their value once and then compared that same value until the timeout. They now read it again on every try.

## 0.3.0 (2026-12-05)

- Fix: `status` run by a user that cannot write its state file, such as a Nagios account when `/run/klp-watch`
  does not exist, kept a stalled transition at WARNING for ever, and the reason went only to a debug log line.
  It now reports `state-unwritable` (WARNING) with a hint and logs a warning. The README and install guide show
  the tmpfiles.d line that gives such a user the folder at every boot.
- CITATION.cff and .zenodo.json, so the tool can be cited at a fixed version.
- Fix: on a host with many threads the agent could keep a CPU busy for as long as a transition was held. It read
  every thread's `patch_state` on each poll and again in each status round, and one read grows with the thread
  count: on a 4-vCPU guest 315 ms with 16,000 threads and 1.27 s with 64,000. With `--status-every 1` the agent
  used 63% and then all of one CPU. The reads are now spaced so they take at most 10% of one CPU, the last read
  standing in between; the first read of a new transition is never delayed, so blocked tasks are reported as early
  as before.
- Releases ship as a tarball: a statically linked x86_64 binary, a man page built from its `--help` texts
  (`scripts/man.sh`), the contrib files and an install guide (`docs/install.md`). `scripts/release.sh` builds it
  reproducibly from a clean tree.
- New agent metrics: `klp_watch_transition_duration_seconds`, a histogram of transition durations by target and
  result (`completed`, `forced`, `reversed`, `cancelled`, `lost`; `ended` without eBPF), and
  `klp_watch_transition_tasks_pending`, the tasks a running transition still waits for. The patch is not a label:
  the probes read scalar arguments only, and the patch's name is not one of them.
- Fix: a restarted agent counted the age of a transition from the restart, so after `Restart=on-failure` or an
  upgrade a transition that had already stalled raised `transition-stalled` only after another `--stall-after`
  (600 s by default). The agent now saves its transition clock every status round (`--state`, default
  `/run/klp-watch/agent-state.json`; `--no-state` to keep none) and resumes it when the save is at most
  `--stall-after` old. `klp-watch.service` keeps the folder across restarts.
- `--json-log` can now be rotated. The agent kept writing to the file it opened at start, so after logrotate renamed
  it every later line went to the rotated file, and with `copytruncate` lines could be lost between the copy and the
  truncation. Before each line the agent now checks that the path still names its open file (device and inode) and
  opens it again, creating it, when it does not. New `contrib/logrotate/klp-watch`.
- Fix: on a host without node_exporter, `klp-watch.service` failed at start ("Failed to set up mount namespacing",
  status 226/NAMESPACE) and restarted every 5 seconds, because `ReadWritePaths=` named
  `/var/lib/prometheus/node-exporter`, which does not exist there. Both units now mark the folder optional, and
  `klp-watch status` and the agent skip metrics while the textfile's folder is missing. `status` notes it on
  standard error and still exits by the live patch state; other write errors still fail it.
- Fix: the agent's notes about its metrics file never reached the journal (they went through a logger that shows
  errors only by default). They are now standard-error lines with a journald priority: a missing folder and a
  failing write are each reported once when they start and once when they end, not every round. Under the unit, a
  textfile folder created after the agent started stays read-only for it; the note says to restart
  `klp-watch.service`.
- Warnings from `klp-watch` (trace mode), such as a probe that fails to attach, now show without `RUST_LOG`.
- Fix: a failed read of the eBPF drop counter was reported as 0 drops, so `klp_watch_ring_drops_total` could go
  back to 0 and the `stop` line could say no events were lost when the count was unknown. The count now keeps its
  last good value, failed reads are counted in `klp_watch_ring_drops_read_errors_total`, and `stop` carries
  `"drops_unknown": true` after a failed last read. A `stop` line that reports lost, unknown or malformed events
  is now logged at warning priority. New Prometheus rule `KlpWatchDropCountUnknown` (warning) fires when the drop
  counter could not be read in the last hour.

- `klp-watch doctor`: what klp-watch can do on this kernel and why not. Checks live patch support, lockdown, how
  kprobes attach, privileges, each probe (attached as root, looked up in `/proc/kallsyms` otherwise) and
  `patch_state`; names known quirks (Ksplice, forced transitions before Linux 5.18, kernel options kpatch-build
  refuses); lists the modes that work and recommends one. Text or `--json` (`"schema": 1`); exit 0, 1, 2 or 3.
- `klp-watch status` no longer suggests that `/sys/kernel/livepatch` can be absent on a kernel with live patch
  support: the kernel creates it at boot whenever `CONFIG_LIVEPATCH` is set.
- `scripts/check-doctor.sh`, the acceptance test for `doctor`.
- `SECURITY.md` (private reporting, scope, what each mode needs), `CONTRIBUTING.md`, `ROADMAP.md`, and issue forms
  for bug reports and kernel results.
- `tests/kernel/`: a kernel test suite in the shape of the kernel's own objtool klp tests (`lib.sh`, `run-tests.sh`,
  TAP output, `Bail out!` preflight, declared and probe skips, xfail). An oracle compares klp-watch with the
  kernel's own log and sysfs, never with klp-watch itself; the kernel's livepatch selftest modules are fetched from
  git.kernel.org for the running kernel and built at test time. Fourteen tests, one scenario each, run with and
  without eBPF. Each clock calibration point is the median of three marks, and the TAP header records whether time
  sync ran, because time sync slews `CLOCK_MONOTONIC` during a run; test guests should run with it off from boot.
  Known gap, recorded by `test-reverse` as an expected failure: where the compiler inlines `klp_start_transition`
  into `klp_reverse_transition`, a kprobe cannot see the start of a reversed transition.

## 0.2.0 (2026-11-30)

- `klp-watch status`: a one-shot report from sysfs, `/sys/module` and the kernel taint, with no root and no eBPF.
  Exit codes 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN; text, `--json` (`"schema": 1`) or `--nagios` output;
  `--textfile` writes Prometheus metrics atomically. Findings: a transition in progress, a transition past
  `--stall-after` (default 600 s, clock kept in `/run/klp-watch/status-state.json`), a disabled patch, a live patch
  module left loaded without its patch, unreadable state. Attributes a kernel does not have are absent, never 0.
- `klp-watch agent`: an always-on service. eBPF tracing with a sysfs fallback (`--no-ebpf`, or automatic with an
  `ebpf-unavailable` alert), a status round every `--status-every` seconds, alerts raised once per change
  (`"event":"alert"`, state firing, resolved or event), a journald priority on every line, `--json-log` for Wazuh and
  similar tools, `--textfile` metrics including agent counters. Alerts: transition stalled, enable failed, transition
  forced, module left without its patch, transition in progress (notice only), eBPF unavailable.
- Notifications from the agent: `--webhook-file` (generic JSON, Slack, Microsoft Teams; URLs never on a command line
  or in logs), `--mail-to` through `sendmail -t`, minimum severity, cooldown and an hourly cap. Normal transitions
  are not notified.
- Every finding and alert carries a short "what to do" hint (text, JSON `hint`, alerts, chat and mail).
- `klp_watch_kernel_info{release}` and the other `klp_watch_*` series for Prometheus.
- `contrib/`: Prometheus alert rules with promtool unit tests, a Grafana dashboard, Wazuh rules for the JSON log,
  systemd units for the status timer and the agent, and a drop-in for notifications.
- Acceptance scripts for test VMs: `scripts/check-status.sh`, `check-agent.sh`, `check-notify.sh`, `check-noebpf.sh`,
  `check-wazuh.py`, `check-grafana.py`, and `scripts/klpw_fail.c`, a live patch that fails to enable.
- Tested on Ubuntu 22.04 (5.15), Ubuntu 24.04 (6.8), Debian 13 (6.12) and Ubuntu 26.04 (7.0); see `docs/results.md`.

## 0.1.0 (2026-11-28)

- Every output line is serialized with serde_json; record types: `start`, `probe`, `klp`,
  `sysfs`, `blocked`, `stop`.
- `wall_ns` is the event's own time (kernel monotonic timestamp plus the realtime offset sampled
  at read), not the time user space read it. Replaces `wall_ms`.
- `blocked` records: the threads holding up a transition, from
  `/proc/<pid>/task/<tid>/patch_state`, with `wchan` and, with `--stacks`, the kernel stack.
- New probes: the return of `klp_enable_patch` (`ret`) and `klp_try_complete_transition`
  (completion attempts). `klp_init_transition` carries the transition's `target`.
- `klp` records carry the thread id as well as the process id.
- `stop` reports `drops` (a per-CPU counter in the eBPF program for full ring buffers) and
  `malformed`.
- `sysfs` records only on change, including a `present: false` record when a patch goes away.
- SIGTERM stops klp-watch like Ctrl-C; events still in the ring buffer are printed before `stop`.
- `scripts/smoke.sh` and the new `scripts/smoke-blocked.sh` check the recorded JSON and fail on any
  mismatch.
- The probe table is defined once, in `klp-watch-common`; the event layout is fixed by a
  compile-time size check.
- Unit tests for everything that needs no kernel (`klp-watch-core`), and GitHub Actions for
  formatting, tests, clippy and the eBPF build.
- Tested on Ubuntu 22.04 (5.15), Ubuntu 24.04 (6.8), Debian 13 (6.12) and Ubuntu 26.04 (7.0); see
  `docs/results.md`.
