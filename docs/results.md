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
