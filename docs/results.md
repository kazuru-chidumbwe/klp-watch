# Tested kernels

One row per kernel and test. "Attached" counts the probed functions that attached. Each test ran in a
throwaway KVM guest with the modules built from the matching kernel tag on git.kernel.org.

| Date | Kernel | Distribution | Attached | Test | Result |
| --- | --- | --- | --- | --- | --- |
| 2026-11-07 | 6.12.111+deb13-amd64 | Debian 13 | 7 of 7 | `scripts/smoke.sh` with `livepatch-sample` | enable: start to complete 1.06 s; disable: 1.92 s; sysfs agrees |
| 2026-11-28 | 5.15.0-203-generic | Ubuntu 22.04 | 9 of 9 | `scripts/smoke.sh` with `livepatch-sample` | enable: start to complete 1.37 s; disable: 1.39 s; sysfs agrees |
| 2026-11-28 | 5.15.0-203-generic | Ubuntu 22.04 | 9 of 9 | `scripts/smoke-blocked.sh` with the selftest callback modules | held 7.0 s by kworker/3:1+events (wchan msleep); 8 completion attempts; released and completed |
| 2026-11-28 | 6.8.0-147-generic | Ubuntu 24.04 | 9 of 9 | `scripts/smoke.sh` with `livepatch-sample` | enable: start to complete 261.6 ms; disable: 284.1 ms; sysfs agrees |
| 2026-11-28 | 6.8.0-147-generic | Ubuntu 24.04 | 9 of 9 | `scripts/smoke-blocked.sh` with the selftest callback modules | held 6.8 s by kworker/0:0+events (wchan msleep); 7 completion attempts; released and completed |
| 2026-11-28 | 6.12.118+deb13-amd64 | Debian 13 | 9 of 9 | `scripts/smoke.sh` with `livepatch-sample` | enable: start to complete 1.85 s; disable: 251.6 ms; sysfs agrees |
| 2026-11-28 | 6.12.118+deb13-amd64 | Debian 13 | 9 of 9 | `scripts/smoke-blocked.sh` with the selftest callback modules | held 7.0 s by kworker/0:3+events (wchan msleep); 7 completion attempts; released and completed |
| 2026-11-28 | 7.0.0-43-generic | Ubuntu 26.04 | 9 of 9 | `scripts/smoke.sh` with `livepatch-sample` | enable: start to complete 900.9 ms; disable: 1.3 ms; sysfs agrees |
| 2026-11-28 | 7.0.0-43-generic | Ubuntu 26.04 | 9 of 9 | `scripts/smoke-blocked.sh` with the selftest callback modules | held 6.6 s by kworker/1:2+events (wchan msleep); 7 completion attempts; released and completed |


## v0.2 (branch `v0.2-agent`): status, agent and notifications

Each script below ran in a throwaway KVM guest as written in `scripts/`, with the expected results fixed in the
script before the run. `check-status.sh` runs unprivileged; the agent runs as root.

| Date | Kernel | Distribution | Test | Result |
| --- | --- | --- | --- | --- |
| 2026-11-29 | 5.15.0-203-generic | Ubuntu 22.04 | `scripts/check-status.sh` | 8 of 8 |
| 2026-11-29 | 6.12.118+deb13-amd64 | Debian 13 | `scripts/check-status.sh` | 8 of 8 |
| 2026-11-29 | 7.0.0-43-generic | Ubuntu 26.04 | `scripts/check-status.sh` | 8 of 8 |
| 2026-11-29 | 6.8.0-147-generic | Ubuntu 24.04 | `scripts/check-status.sh` | 8 of 8 |
| 2026-11-29 | 6.8.0-147-generic | Ubuntu 24.04 | `scripts/check-notify.sh` | 14 of 14; 3 deliveries to each target |

## doctor

`scripts/check-doctor.sh` in a throwaway KVM guest as the unprivileged user, sudo for the root runs; with
`LOCKDOWN=1` the guest was rebooted afterwards.

| Date | Kernel | Distribution | Test | Result |
| --- | --- | --- | --- | --- |
| 2026-12-01 | 5.15.0-204-generic | Ubuntu 22.04 | `scripts/check-doctor.sh` | 16 of 16; 9 of 9 attached; forced-transition quirk named |
| 2026-12-01 | 6.8.0-147-generic | Ubuntu 24.04 | `scripts/check-doctor.sh` | 16 of 16; 9 of 9 attached |
| 2026-12-01 | 6.12.118+deb13-amd64 | Debian 13 | `scripts/check-doctor.sh` | 16 of 16; 9 of 9 attached; kpatch-build quirk named (IBT) |
| 2026-12-01 | 6.12.118+deb13-amd64 | Debian 13 | `LOCKDOWN=1 scripts/check-doctor.sh` | 20 of 20; under confidentiality 0 of 9 attached, `--no-ebpf` recommended |
| 2026-12-01 | 7.0.0-44-generic | Ubuntu 26.04 | `scripts/check-doctor.sh` | 16 of 16; 9 of 9 attached |
| 2026-12-01 | 7.0.0-44-generic | Ubuntu 26.04 | `LOCKDOWN=1 scripts/check-doctor.sh` | 20 of 20; under confidentiality 0 of 9 attached, `--no-ebpf` recommended |
| 2026-11-29 | 6.8.0-147-generic | Ubuntu 24.04 | `scripts/check-agent.sh` | 16 of 16 |
| 2026-11-29 | 5.15.0-204-generic | Ubuntu 22.04 | `scripts/check-agent.sh` | 16 of 16 |
| 2026-11-29 | 6.12.118+deb13-amd64 | Debian 13 | `scripts/check-agent.sh` | 16 of 16 |
| 2026-11-29 | 7.0.0-44-generic | Ubuntu 26.04 | `scripts/check-agent.sh` | 16 of 16 |
| 2026-11-29 | 5.15.0-204-generic | Ubuntu 22.04 | `scripts/check-notify.sh` | 14 of 14; 3 deliveries to each target |
| 2026-11-29 | 6.12.118+deb13-amd64 | Debian 13 | `scripts/check-notify.sh` | 14 of 14; 3 deliveries to each target |
| 2026-11-29 | 7.0.0-44-generic | Ubuntu 26.04 | `scripts/check-notify.sh` | 14 of 14; 3 deliveries to each target |

| 2026-11-29 | 5.15.0-204-generic | Ubuntu 22.04 | `scripts/check-noebpf.sh` | 10 of 10 |
| 2026-11-29 | 7.0.0-44-generic | Ubuntu 26.04 | `scripts/check-noebpf.sh` | 10 of 10 |
| 2026-11-29 | 6.12.118+deb13-amd64 | Debian 13 | `scripts/check-wazuh.py` on the JSON log of a `check-agent.sh` run, Wazuh manager 4.12.0 | 65 of 65 lines fire the expected rule (or none) |
| 2026-11-29 | 6.12.118+deb13-amd64 | Debian 13 | `scripts/check-grafana.py` on the metrics of that run, node_exporter 1.9.1, Prometheus 3.5.0, Grafana 12.0.2 | 14 of 14: every panel query returns data (the transition panel is empty, as expected with no transition), import and read back |

On Linux 5.15, forcing one transition marks every loaded patch as forced, so their modules can no longer be
unloaded; `check-agent.sh` therefore removes the sample patch before it forces a transition.

Oracle Ksplice does not use the kernel's livepatch interface: on Oracle Linux 9.8 with Ksplice updates applied,
`/sys/kernel/livepatch` stays empty, so klp-watch does not see Ksplice updates.

## Kernel test suite (`tests/kernel/`)

`sudo tests/kernel/run-tests.sh` in a throwaway KVM guest, both modes, 1 Dec 2026, on the code of commit c9f9b5f (the
run was made before the branch was rebased onto main; the rebase changed only the community files). The oracle
checks klp-watch against the kernel's own log and sysfs (see `tests/kernel/README.md`).

| Kernel | Distribution | Pass | Fail | Expected failure | Worst calibrated gap | Enable lead |
| --- | --- | --- | --- | --- | --- | --- |
| 5.15.0-204-generic | Ubuntu 22.04 | 13 of 14 | 0 | 1 | 0.243 ms | 34.047 ms |
| 6.8.0-147-generic | Ubuntu 24.04 | 14 of 14 | 0 | 0 | 0.233 ms | 0.275 ms |
| 6.12.118+deb13-amd64 | Debian 13 | 13 of 14 | 0 | 1 | 1.495 ms | 1.393 ms |
| 7.0.0-44-generic | Ubuntu 26.04 | 13 of 14 | 0 | 1 | 0.171 ms | 0.500 ms |

The expected failure is `test-reverse` with eBPF: on 5.15, 6.12 and 7.0 the compiler inlined
`klp_start_transition` into `klp_reverse_transition`, so the start of a reversed transition is not seen; on 6.8 the
call is real and the test passes. "Enable lead" is how long before the kernel's "enabling patch" line the
`klp_enable_patch` probe fired: the kernel's own symbol lookups, a linear kallsyms scan on 5.15. On Debian 13 the
calibration's own uncertainty is 1.22 ms on average (0.008 ms on Ubuntu 24.04), because writing a line to
`/dev/kmsg` takes longer there; that, not klp-watch, sets its worst gap.

Every check was watched failing on Ubuntu 26.04 at the same commit, with a klp-watch build broken on purpose:
wrong transition direction (`target`), a dropped start event (`missing`), a wrong return value (`ret`), timestamps
50 ms late (`timing`), no sysfs reading (`sysfs-seen`), a wrong status flag (`reconcile-enabled`, without eBPF),
no blocked-task report (`blocked-reported`, without eBPF): 7 of 7 caught at the named check.


### Repeated runs

The whole suite, both modes, 12 times on six kernels (5.15.0-204-generic Ubuntu 22.04, 6.8.0-147-generic Ubuntu
24.04, 7.0.0-44-generic Ubuntu 26.04, 6.1.0-57-amd64 Debian 12, 6.12.118+deb13-amd64 Debian 13,
5.14.0-741.22.1.el9_9 Rocky Linux 9), 4 Dec 2026, on the code of commit e77e834: 1,440 results. Every test gave the
same result in all 12 rounds on every kernel but one. `test-reverse` with eBPF on Ubuntu 24.04 failed twice at the
`clock` check: the kernel's log clock and `CLOCK_MONOTONIC` moved 3.5 ms and 2.3 ms apart during the test, and the
harness does not judge timing then; every check before it passed. The expected failure of `test-reverse` with eBPF
held in all 12 rounds on 5.15, 6.1, 6.12 and 7.0. On Rocky Linux 9 the test passed in all 12 rounds where it was
expected to fail: the harness took the tail jump `jmpq` to `klp_start_transition` for inlining, which commit
6bb5138 corrects (the suite then passes on all seven kernels, openSUSE Leap 15.6 included). Two more rounds are not
counted: git.kernel.org refused the host for 42 minutes, so the harness stopped before any test, unable to fetch the
test modules.

## v0.4.2 (release commit 72c4258)

The release binary (sha256 prefix daeeb05e732da0d9), from the release tarball, in throwaway KVM guests on seven
kernels, 9-10 Dec 2026.

### Kernel test suite, 12 rounds

`tests/kernel/run-tests.sh`, 21 tests in both modes, 12 rounds on each kernel: 84 runs of 42 results each. No test
failed and every result was the same in all 12 rounds. Three tests per mode are skipped by declaration in every run:
`test-forced`, which runs apart on a fresh boot, and two that need eBPF or only one mode. The expected failure is
`test-reverse` with eBPF where the compiler folded `klp_start_transition` into `klp_reverse_transition`. The time
difference is the largest gap between a klp-watch event and the kernel log line it matches in one test, as the
median and the maximum over all tests and rounds; the oracle's bound is 10 ms.

| Distribution | Kernel | Passed, eBPF | Passed, polling | Expected failures | Time difference, median / maximum |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 22.04 | 5.15.0-204 | 17 of 18 | 18 of 18 | 1 | 0.13 / 2.42 ms |
| Ubuntu 24.04 | 6.8.0-147 | 18 of 18 | 18 of 18 | 0 | 0.04 / 1.43 ms |
| Ubuntu 26.04 | 7.0.0-44 | 17 of 18 | 18 of 18 | 1 | 0.06 / 6.39 ms |
| Debian 12 | 6.1.0-57 | 17 of 18 | 18 of 18 | 1 | 0.08 / 0.42 ms |
| Debian 13 | 6.12.118 | 17 of 18 | 18 of 18 | 1 | 0.06 / 1.26 ms |
| Rocky Linux 9 | 5.14.0-741.22.1 | 18 of 18 | 18 of 18 | 0 | 0.04 / 0.36 ms |
| openSUSE Leap 15.6 | 6.4.0-150600.23.103 | 18 of 18 | 18 of 18 | 0 | 0.05 / 0.78 ms |

`test-ring-pressure` ran klp-watch's programs 5,000 times while it was paused: in all 84 runs klp-watch reported
4,681 events (the ring's capacity) and 319 counted drops. `test-forced` passed on a fresh boot of each kernel in both
modes. Against the same census at commit 5d10b3c, the only change is the new `test-enable-busy`
passing: 168 results, 12 rounds by seven kernels by two modes.

The unit tier (`cargo test -p klp-watch-core -p klp-watch-common`) passed 156 tests: 129 in the library, 21
property tests and 6 replays of real agent runs. Planted faults: each of 38 broken behaviours of the core library
failed a unit test; each of seven broken builds failed the named kernel check on Debian 12 and on Rocky Linux 9
(14 of 14). The oracle's self-test passed its 86 cases: 56 planted errors, 20 clean runs and 10 inputs with known
values.

### Cost

The agent from the release binary, in guests with four virtual CPUs and 4 GiB of memory, one hour idle and one hour
with 12 enable and disable cycles and three transitions held for 120 s, read every 10 s.

| Distribution | Mode | CPU, mean | CPU time in 2 h | CPU, highest 10 s | Memory, median / maximum |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 24.04 | eBPF | 0.31% | 22.4 s | 8.6% | 3.26 / 3.27 MiB |
| Ubuntu 24.04 | eBPF with stacks | 0.31% | 22.2 s | 7.8% | 3.26 / 3.27 MiB |
| Ubuntu 24.04 | polling | 0.22% | 15.7 s | 3.6% | 1.95 / 2.02 MiB |
| Rocky Linux 9 | eBPF | 0.16% | 11.8 s | 1.7% | 5.22 / 5.23 MiB |
| Rocky Linux 9 | eBPF with stacks | 0.18% | 13.0 s | 2.2% | 5.22 / 5.25 MiB |
| Rocky Linux 9 | polling | 0.15% | 11.1 s | 1.6% | 3.97 / 4.01 MiB |

On Ubuntu 24.04 with 64,000 extra threads and a status round every second, the agent used 1.88% of one CPU with no
extra threads and 10.73% with them in eBPF mode (1.82% and 10.57% polling), and at most 3,404 kB of memory (2,244 kB polling). Reading one holding
task's stack took about 20 µs.

## v0.4.6 (release commit c6e6fa9)

The release binary (sha256 prefix b475b16b3284113d), from the release tarball, in throwaway KVM guests,
18-21 Dec 2026.

### Kernel test suite, 12 rounds

`tests/kernel/run-tests.sh`, 22 tests in both modes, 12 rounds on each kernel: 84 runs of 44 results each. No test
failed and every result was the same in all 12 rounds. The declared skips and the expected failure are as at 0.4.2.

| Distribution | Kernel | Passed, eBPF | Passed, polling | Expected failures | Time difference, median / maximum |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 22.04 | 5.15.0-204 | 18 of 19 | 19 of 19 | 1 | 0.13 / 1.36 ms |
| Ubuntu 24.04 | 6.8.0-147 | 19 of 19 | 19 of 19 | 0 | 0.04 / 0.31 ms |
| Ubuntu 26.04 | 7.0.0-44 | 18 of 19 | 19 of 19 | 1 | 0.07 / 2.81 ms |
| Debian 12 | 6.1.0-57 | 18 of 19 | 19 of 19 | 1 | 0.07 / 1.36 ms |
| Debian 13 | 6.12.118 | 18 of 19 | 19 of 19 | 1 | 0.07 / 0.96 ms |
| Rocky Linux 9 | 5.14.0-741.22.1 | 19 of 19 | 19 of 19 | 0 | 0.06 / 1.58 ms |
| openSUSE Leap 15.6 | 6.4.0-150600.23.103 | 19 of 19 | 19 of 19 | 0 | 0.05 / 1.12 ms |

The same census at 0.4.3 failed `test-metrics` with eBPF in 40 of 84 runs, and at 0.4.4 failed `test-replaced` with
eBPF once in 84; the changes under 0.4.4 and 0.4.6 in the changelog are the fixes.

One run each on mainline kernels, Fedora 45 (44 results, none failed) and Debian 13's 6.12.122 (the expected failure
only): 5.10.276, 5.15.227, 6.6.165, 6.12.122, 6.18.68 and 7.3.9. From 6.6 on no test failed. On 5.10 and 5.15
`test-probes`, `test-quiet` and `test-ring-pressure` fail with eBPF: `klp_check_and_switch_task` first appears in
Linux 5.16, so the hold probes do not attach there and the reason a task holds a transition is inferred.

Planted faults: each of 38 broken behaviours of the core library failed a unit test (183 tests), and each of seven
broken builds failed the named kernel check on Debian 12 and on Rocky Linux 9. The oracle's self-test passed its 91
cases. Mutation testing of the core library with cargo-mutants: of 882 mutants 46 do not build, 815 are caught and 21
survive, 16 of them in the pairing of replaced patches with the patch that replaced them.

### Cost

As at 0.4.2: one hour idle and one hour with 12 enable and disable cycles and three transitions held for 120 s.

| Distribution | Mode | CPU, mean | CPU time in 2 h | CPU, highest 10 s | Memory, median / maximum |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 24.04 | eBPF | 0.29% | 20.6 s | 8.0% | 3.48 / 3.50 MiB |
| Ubuntu 24.04 | eBPF with stacks | 0.33% | 23.5 s | 8.2% | 3.48 / 3.51 MiB |
| Ubuntu 24.04 | polling | 0.21% | 15.2 s | 3.8% | 2.00 / 2.05 MiB |
| Rocky Linux 9 | eBPF | 0.17% | 12.5 s | 1.9% | 5.43 / 5.46 MiB |
| Rocky Linux 9 | eBPF with stacks | 0.20% | 14.0 s | 2.2% | 5.43 / 5.47 MiB |
| Rocky Linux 9 | polling | 0.16% | 11.8 s | 1.8% | 4.03 / 4.05 MiB |

On Ubuntu 24.04 with a transition held and a status round every second, the agent used 1.82% of one CPU with no extra
threads and 10.73% with 64,000 in eBPF mode (1.87% and 10.60% polling), and at most 3,636 kB of memory (2,344 kB
polling).

## v0.5.0 (candidate, commit f4eebe9)

The binary (sha256 prefix d7f5ec738b0fd740) from the release tarball, in throwaway KVM guests, 30 Dec 2026.

### Kernel test suite, one round

`tests/kernel/run-tests.sh`, 25 tests in both modes, once on each kernel. No test failed. `test-reverse` fails as
expected with eBPF on Ubuntu 22.04, Ubuntu 26.04, Debian 12 and Debian 13, as at 0.4.6. `test-two-builds` runs this
build, whose eBPF programs are in C, and the 0.4.6 release binary, whose programs are in Rust, on the same transitions.
Every kernel event was equal in every field but its times, and both named the same task and function for the held
transition.

| Distribution | Kernel | Passed | Expected failures | Declared skips | Equal kernel events, C and Rust |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 22.04 | 5.15.0-208 | 41 | 1 | 8 | 348 of 348 |
| Ubuntu 24.04 | 6.8.0-155 | 42 | 0 | 8 | 295 of 295 |
| Ubuntu 26.04 | 7.0.0-48 | 41 | 1 | 8 | 298 of 298 |
| Debian 12 | 6.1.0-59 | 41 | 1 | 8 | 351 of 351 |
| Debian 13 | 6.12.122 | 41 | 1 | 8 | 296 of 296 |
| Rocky Linux 9 | 5.14.0-741.22.1 | 42 | 0 | 8 | 295 of 295 |
| openSUSE Leap 15.6 | 6.4.0-150600.23.103 | 42 | 0 | 8 | 296 of 296 |

`test-enable-stack` is new. The build before this one fails it on Ubuntu 24.04 and Rocky Linux 9, because klp-watch read the
stack of the thread that was enabling a patch and the kernel warned; this build passes it on all seven kernels.

In an earlier build of 0.5.0, two errors planted in the C programs, a wrong verdict and a
wrong source of a switch, were both caught by `test-two-builds`.

### CVE view

`klp-watch cves` on openSUSE Leap 15.6 with SUSE's public live patch for 6.4.0-150600.20: it reported the patch in
force, then loaded but disabled, then not loaded, as sysfs and the module list showed, and said that no source lists a
CVE for it, because the package's changelog names none.

On RHEL 9 with a live patch package whose changelog names CVEs, read every second: the view listed every CVE of the
version in force, except after the package was removed (see `docs/cves.md`), and it never showed a CVE as in force for
more than 1 s while the kernel log said that it was not.

### Container image

Beside the native binary on Debian 13 with podman, six held transitions: 94 of 94 kernel events equal, and the holder
and its function equal in all six. In one of them the image also listed 41 tasks under the old target, 89 ms after the
start of the disable that followed: the known limit in `CHANGELOG.md`. See `docs/container.md` for what the default
AppArmor profile hides.
