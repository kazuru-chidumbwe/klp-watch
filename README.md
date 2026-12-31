# klp-watch

[![ci](https://github.com/kazuru-chidumbwe/klp-watch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kazuru-chidumbwe/klp-watch/actions/workflows/ci.yml)
[![Software DOI](https://img.shields.io/badge/software-10.5281%2Fzenodo.24992758-blue)](https://doi.org/10.5281/zenodo.24992758)
[![License](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0%20%7C%20eBPF%20MIT%2FGPL--2.0-blue)](LICENSE.txt)

klp-watch watches Linux kernel live patches. It tells you which patches are loaded and enabled, whether a patch
finished applying, which tasks hold a transition up and where they sleep, and when a patch fails to enable, is
forced, stalls, or is disabled while its module stays loaded. It only observes; it never changes a patch.

The commands:

| Command | For | Needs |
| --- | --- | --- |
| `klp-watch status` | a one-shot report with monitoring exit codes, for cron, Nagios, Icinga, Zabbix or a Prometheus textfile | no root, no eBPF |
| `klp-watch agent` | an always-on service: alerts in the journal, Prometheus metrics, webhooks (Slack, Teams, any JSON endpoint) and mail | root for eBPF; falls back to polling sysfs |
| `klp-watch` | a trace: one JSON line per live patch event, for debugging a transition | root |
| `klp-watch doctor` | what works on this kernel and why not, before you choose one of the above | root to attach the probes |
| `klp-watch cves` | the CVEs the live patches on this host are said to fix, and whether each patch is in force; see [`docs/cves.md`](docs/cves.md) | no root, no eBPF |

Install: one statically linked x86_64 binary with its man page and systemd units, the same on every distribution;
see [`docs/install.md`](docs/install.md). It also runs as a container: [`docs/container.md`](docs/container.md).
Prometheus alert rules, a Grafana dashboard, Wazuh rules and a logrotate file are in [`contrib/`](contrib). To build
from source, see [Build](#build).

User space is written in Rust with [Aya](https://aya-rs.dev), the eBPF programs in C with libbpf's headers.

How a live patch transition works, what holds one up, and how klp-watch watches it:
[Watching Linux live patch transitions with eBPF](https://kazuru.hashnode.dev/watching-linux-live-patch-transitions-with-ebpf).

License: MIT or Apache-2.0 for user space; the eBPF program is dual MIT/GPL. See
[`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE) and [`LICENSE-GPL2`](LICENSE-GPL2).

## With or without eBPF

eBPF is optional. `klp-watch status` never uses it, and `klp-watch agent --no-ebpf` (or an agent on a host where eBPF
is not allowed) polls sysfs and `/proc` instead. What each setup sees:

| | `status` (no root) | `agent --no-ebpf` | `agent` with eBPF |
| --- | --- | --- | --- |
| Patches loaded, enabled, in transition | yes | yes | yes |
| A stalled transition, with its duration | yes, with a writable state file (`state-unwritable` otherwise) | yes | yes |
| A live patch module left loaded without its patch | yes | yes | yes |
| The threads holding a transition up, with their kernel stacks | no | yes | yes |
| Why each thread holds it: running, sleeping in a named function, an unreliable stack | no | inferred from `/proc` | yes, the kernel's own reason |
| A patch that failed to enable (it never appears in sysfs) | no | no | yes |
| A forced transition | no | no | yes |
| When each transition step happened | no | to the poll interval | yes, from the kernel's clock |

eBPF adds the events that leave no trace in sysfs, and exact timing without polling. The programs only read
arguments and return values of thirteen probes on ten live patch functions, in the two on
`klp_check_and_switch_task` a task's thread id and the name of the function it sleeps in, and in the two on
`klp_update_patch_state` a task's patch state; they never change kernel state, and the kernel verifies them before they
run. Kernel lockdown in confidentiality mode, or a policy against eBPF, rules them out; `status` and
`agent --no-ebpf` still work there, as the table shows. `klp-watch doctor` says which applies on a host.

## Known limits

- When a held transition ends and its reverse starts at once, a scan of the tasks within the first tens of
  milliseconds of the reverse can list tasks under the old direction. The transition records are not affected.
- On mainline kernels before 5.16 the reason a task holds a transition is inferred, because
  `klp_check_and_switch_task` does not exist there.
- `doctor` reports BTF as not needed. The switch counts need it, and so does the `replaced` record on a kernel without
  the sysfs `replace` attribute.

## Build

Needs stable Rust (rustup selects the pinned release from `rust-toolchain.toml`), clang with the BPF target, and
libbpf's headers: `clang libbpf-dev` on Debian and Ubuntu, `clang libbpf-devel` on Fedora, RHEL and SUSE. Releases
are built with the versions in [`scripts/toolchain.env`](scripts/toolchain.env); `scripts/check-toolchain.sh` says
whether a machine has them. klp-watch runs on Linux 5.8 or later with `CONFIG_LIVEPATCH`.

```bash
git clone https://github.com/kazuru-chidumbwe/klp-watch.git
cd klp-watch
cargo build --release
```

## klp-watch doctor

Says what klp-watch can do on this kernel, and why not: live patch support, kernel lockdown, the way kprobes attach,
privileges, each of the nine event probes, whether the tasks that hold a transition up can be found, and whether their
reason comes from the kernel or is inferred (the two probes on `klp_check_and_switch_task`). It ends with the
modes that work and the one to run. As root it attaches every probe and detaches it again at once; without root it
looks the probe functions up in `/proc/kallsyms` and says that it did. It also names known quirks of the kernel:
Ksplice (which klp-watch cannot see), forced transitions before Linux 5.18, kernel options kpatch-build refuses,
and what a BPF fexit or fmod_ret program does to transitions on x86-64 before Linux 6.19 (see
[`trampoline-on-stack`](docs/alerts.md#trampoline-on-stack)).

```text
$ sudo klp-watch doctor
klp-watch doctor: kernel 6.8.0-147-generic

  ok    livepatch   /sys/kernel/livepatch present
  ok    lockdown    none
  ok    kprobes     perf kprobe PMU present
  info  tracefs     mounted at /sys/kernel/tracing
  info  btf         /sys/kernel/btf/vmlinux present (not needed by this version)
  info  config      kernel configuration read from /boot/config-6.8.0-147-generic
  ok    privileges  root
  ok    probes      9 of 9 attached
  ok    hold-reason from the kernel (klp_check_and_switch_task; task_struct.pid at byte 2488)
  ok    tasks       patch_state readable for every task

Known quirks:
  - with the frame-pointer unwinder, the stack of a task asleep in a function traced by a BPF fexit or fmod_ret program lacks that function's caller, so a transition can complete while the caller still runs code the patch replaces (changed in 6.19 by 402e44b31e9d, CONFIG_DYNAMIC_FTRACE_WITH_JMP)

Modes:
  eBPF agent        yes  all required probes attached
  --no-ebpf agent   yes  polls /sys/kernel/livepatch and patch_state; root sees every task
  status            yes  reads /sys/kernel/livepatch; no root

Recommended: klp-watch agent
```

With lockdown raised to confidentiality on an Ubuntu 26.04 guest, every probe fails in `perf_event_open`, the lockdown
and probes checks fail, and doctor recommends `klp-watch agent --no-ebpf`.

`--json` prints one object (`"schema": 1`) with the checks, every probe, the quirks, the modes and `recommended`
(`ebpf-agent`, `no-ebpf-agent` or `none`); `--no-attach` looks the probes up even as root. Exit status: 0 the eBPF
agent works and nothing needs attention, 1 something needs attention, 2 the kernel has no live patch support, 3
doctor itself failed.

## klp-watch status

Reads `/sys/kernel/livepatch`, `/sys/module` and the kernel taint, prints a report and exits with the status. It
needs no root. Output from Ubuntu 26.04 (7.0.0-43-generic) with the kernel's selftest patch held mid-transition:

```text
$ klp-watch status --stall-after 5
LIVEPATCH CRITICAL - test_klp_callbacks_demo has been patching for 6 s (limit 5 s); some tasks have not switched  kernel 7.0.0-43-generic
  patch livepatch_sample: enabled yes, in transition no, replace no, stack order 1
    vmlinux: 1 function(s), patched yes
  patch test_klp_callbacks_demo: enabled yes, in transition yes, replace no, stack order 2
    test_klp_callbacks_busy: 1 function(s), patched yes
    test_klp_callbacks_mod: 0 function(s), patched no
    vmlinux: 0 function(s), patched yes
  CRITICAL: test_klp_callbacks_demo has been patching for 6 s (limit 5 s); some tasks have not switched
    what to do: Run `klp-watch --stacks` to see which tasks hold it up and where they sleep; the kernel keeps retrying. Forcing the transition skips the consistency check and is a last resort.
  kernel taint K is set: a live patch was applied since boot
```

Every finding comes with a short "what to do" hint, in the text, in `--json` (`hint`), in the agent's alerts and in
notifications. The hints point at evidence to gather and name forcing a transition only as a last resort.

`--nagios` prints one line with performance data:

```text
LIVEPATCH WARNING - live patch module livepatch_sample is loaded but has no active patch (disabled or replaced, not unloaded) | patches=1 enabled=1 transition=0 orphan_modules=1
```

| Exit | Meaning |
| --- | --- |
| 0 OK | no live patches, or every patch settled |
| 1 WARNING | a patch is in transition, or a live patch module is loaded with no active patch (disabled or replaced by a cumulative patch, never unloaded), or the state file cannot be written |
| 2 CRITICAL | a transition has run longer than `--stall-after` (default 600 s) |
| 3 UNKNOWN | the state cannot be read, or a wrong argument |

The transition clock is kept between runs in `/run/klp-watch/status-state.json` (`--state FILE`, `--no-state`).
A user that cannot write it, such as a Nagios account when `/run/klp-watch` does not exist, gets the warning
`state-unwritable`, because without the clock a stalled transition cannot become critical. Create the folder at boot
with a tmpfiles.d line such as `d /run/klp-watch 0755 nagios nagios -`, or pass `--state` a path that user can write.
When the agent runs on the same host and saved its clock in the last 120 s (`/run/klp-watch/agent-state.json`,
`--agent-state FILE`), `status` dates a transition from the earlier of the two starts, so a check run every few
minutes reports the age the agent sees, which with eBPF counts from the kernel's start of the transition.
`--json` prints one JSON object (`"schema": 1`). `--textfile FILE` also writes Prometheus metrics, atomically, for
the node_exporter textfile collector, including the running kernel (`klp_watch_kernel_info{release}`). Attributes an older kernel does not have (`patched` before 6.1, `replace`
before 6.11, `stack_order` before 6.14) are absent, never reported as 0.
If the textfile's folder does not exist (a host without node_exporter), metrics are skipped with a note on
standard error, and the check still reports and exits by the live patch state; any other write error still fails.
The agent notes a missing folder or a failing write once, not every round. If node_exporter is installed after the
agent's unit started, restart `klp-watch.service`: the unit only makes the folder writable when it starts.

`contrib/systemd/klp-watch-status.{service,timer}` run it every minute; a CRITICAL or UNKNOWN result fails the unit,
so any monitoring of failed systemd units alerts.

## klp-watch agent

An always-on service. It traces live patch events with eBPF (where eBPF is not available it polls sysfs and says
so), checks status every `--status-every` seconds (default 15), and raises an alert once when a condition starts,
changes severity or ends. Every line is JSON with a journald priority prefix, so the journal carries alerts at the
right level:

| Alert `code` | Severity, journal priority | When |
| --- | --- | --- |
| `transition-stalled` | critical, `crit` | a transition has run longer than `--stall-after` |
| `enable-failed` | critical, `crit` | `klp_enable_patch` returned an error (the failing call itself is logged at `err`) |
| `transition-forced` | warning, `warning` | a transition was forced |
| `module-without-patch` | warning, `warning` | a live patch module stays loaded with no active patch |
| `in-transition` | warning, `notice` | a patch is applying; normal, not notified |
| `ebpf-unavailable` | warning, `warning` | the agent polls sysfs only, so failed enables and forced transitions are not seen |
| `trampoline-on-stack` | warning, `warning` | a patch changed state while tasks slept under a BPF trampoline, on a kernel where that stalls transitions or hides a caller from the kernel's check |
| any, `resolved` | `notice` | the condition ended |

What each alert means and what to do about it: [docs/alerts.md](docs/alerts.md).

```bash
sudo klp-watch agent --textfile /var/lib/prometheus/node-exporter/klp-watch.prom --json-log /var/log/klp-watch/events.jsonl
```

`--textfile` keeps the status metrics plus the agent's counters (`klp_watch_enable_failures_total`,
`klp_watch_transitions_forced_total`, `klp_watch_alerts_total{code,severity}`, `klp_watch_ring_drops_total`,
`klp_watch_ring_drops_read_errors_total` and others), a histogram of transition durations by target and how each
ended, `klp_watch_transition_duration_seconds` (`completed`, `forced`, `reversed`, `cancelled` or `lost` with eBPF;
`ended` without it, which sees only transitions that outlast a poll; its 15 s bucket marks the kernel's first fake
signal), the number of tasks a running transition still waits for, `klp_watch_transition_tasks_pending`, and with
eBPF the passes the kernel made in each transition, `klp_watch_transition_passes`, and its checks of tasks by
verdict, `klp_watch_task_checks_total{verdict}`, and how it switched them, `klp_watch_task_switches_total{route}`
(`check`, by the stack check in a pass over the tasks; `self`, by the stack check on the task itself from the
scheduler, Linux 6.4 and later; `exit`, without a stack check as the task left the kernel or went idle; `forced`).
Every alert code the agent can raise is exported at 0 from
its start, so the first alert of a kind shows in `increase()` and on the dashboard. `--json-log` appends the plain JSON lines to a file for
Wazuh, Filebeat and similar tools. Before each line the agent checks that the path still names the file it has open
and opens it again when it does not, so the file can be rotated by renaming it, with no signal and no
`copytruncate`; `contrib/logrotate/klp-watch` rotates it weekly. The agent keeps when it first saw each transition
in `/run/klp-watch/agent-state.json` (`--state`), so restarting it does not reset the age of a stalled transition.
`contrib/systemd/klp-watch.service` runs the agent hardened, with a capability bounding set.

### Notifications

```bash
# /etc/klp-watch/webhooks, mode 0600: one target per line
slack   https://hooks.slack.com/services/...
teams   https://example.webhook.office.com/...
generic https://alerts.example.org/klp-watch
```

`--webhook-file FILE` sends each alert to every target (Slack text, a Teams adaptive card, or a JSON object);
`--mail-to ADDR` mails it through `sendmail -t`. Webhook URLs carry secrets, so they are read from a file, never
passed on a command line and never logged; under systemd the drop-in
`contrib/systemd/klp-watch.service.d/notify.conf` hands the file to the agent with `LoadCredential=`.
Delivery uses the system's `curl` and `sendmail`, off the main loop; a webhook is given up after 15 s and a
sendmail run is stopped after 30 s, so an endpoint that hangs never holds the agent up or leaves a process behind.
`--notify-min warning|critical`, `--notify-cooldown` (default 600 s for repeated events) and
`--notify-max-per-hour` (default 30) keep it quiet. A resolution is sent when its alert was sent.
`klp-watch agent --notify-test` with the same targets sends one test message to each and exits 0 only when every
target accepted it (docs/install.md, step 6). A message as Slack receives it:

```text
[CRITICAL] host1: a live patch failed to enable: klp_enable_patch returned -22
```

### Grafana

`contrib/grafana/klp-watch.json` is a dashboard for the same metrics: status per host, modules left without their
patch, time since the last check, every live patch with its state, kernel releases, time in transition, alerts by
code, failed enables, forced transitions, whether each agent traces with eBPF, transitions by result, and the tasks
a running transition waits for. Import it and pick the Prometheus data source. `scripts/check-grafana.py` runs every
panel query against a Prometheus fed with real metrics and imports the dashboard through Grafana's API.

### Wazuh

`contrib/wazuh/klp-watch_rules.xml` turns the agent's JSON log (`--json-log`) into Wazuh alerts: failed enables and
stalled transitions at level 12, forced transitions at 8, a module left without its patch at 7, eBPF unavailable at
5, resolutions and transitions at 3, plus an audit trail of every patch enabled and removed. Wazuh's built-in JSON
decoder reads the log (`contrib/wazuh/ossec.conf.snippet`), so no decoder is needed. Each alert's description carries
the message and the hint. `scripts/check-wazuh.py` runs a log through `wazuh-logtest` and checks the rule each line
fires.

### Prometheus alert rules

`contrib/prometheus/klp-watch.rules.yml` holds ten rules for the metrics above (stalled transitions, a module left
without its patch, failed enables, forced transitions, lost events, a lost-event count that could not be read, a
check that stopped running, no eBPF). They
come with `promtool` unit tests: `promtool test rules contrib/prometheus/klp-watch.rules.test.yml`.

## klp-watch (trace)

```bash
sudo ./target/release/klp-watch
```

Leave it running and load or disable a livepatch in another terminal. Stop it with Ctrl-C or SIGTERM.

| Option | Default | Meaning |
| --- | --- | --- |
| `--poll-ms N` | 1000 | how often sysfs and task states are read (task states at most 10% of one CPU) |
| `--blocked-after-ms N` | 2000 | report blocking tasks once a transition has run this long |
| `--stacks` | off | add each blocking task's kernel stack |

Every line is a JSON object with an `event` field. `livepatch-sample` loaded and settled on Ubuntu 24.04
(6.8.0-147-generic), from a `scripts/smoke.sh` run with the 13 `probe` lines left out:

```json
{"event":"start","version":"0.5.0","kernel":"6.8.0-147-generic","wall_ns":1798640349564695266}
{"event":"klp","function":"klp_enable_patch","ts_ns":17351582837,"wall_ns":1798640349607469919,"pid":1213,"tid":1213,"comm":"insmod","replace":false}
{"event":"klp","function":"klp_init_transition","ts_ns":17351718700,"wall_ns":1798640349607605782,"pid":1213,"tid":1213,"comm":"insmod","target":"patched"}
{"event":"sysfs","wall_ns":1798640349609236071,"patch":"livepatch_sample","present":true,"enabled":"0","transition":"1"}
{"event":"klp","function":"klp_start_transition","ts_ns":17364588872,"wall_ns":1798640349620475960,"pid":1213,"tid":1213,"comm":"insmod"}
{"event":"klp","function":"klp_try_complete_transition","ts_ns":17421524237,"wall_ns":1798640349677411325,"pid":1213,"tid":1213,"comm":"insmod"}
{"event":"sysfs","wall_ns":1798640349907190350,"patch":"livepatch_sample","present":true,"enabled":"1","transition":"1"}
{"event":"klp","function":"klp_complete_transition","ts_ns":17723301737,"wall_ns":1798640349979188829,"pid":1213,"tid":1213,"comm":"insmod","checks":{"switched":172,"running":0,"unreliable":0,"sleeping":0,"other":0,"switches":{"check":170,"self":2,"exit":8,"forced":0}}}
{"event":"transition","wall_ns":1798640349979188829,"target":"patched","result":"completed","duration_ns":371583037,"passes":1,"checks":{"switched":172,"running":0,"unreliable":0,"sleeping":0,"other":0,"switches":{"check":170,"self":2,"exit":8,"forced":0}}}
{"event":"klp","function":"klp_enable_patch","ts_ns":17723493244,"wall_ns":1798640349979380336,"pid":1213,"tid":1213,"comm":"insmod","ret":0}
{"event":"sysfs","wall_ns":1798640350078639113,"patch":"livepatch_sample","present":true,"enabled":"1","transition":"0"}
```

Here every task switched on the first attempt (`passes` is 1), so `insmod` completed the transition itself, 372 ms
after it began and before `klp_enable_patch` returned 0. Lines come out in the order klp-watch handles them, so a
`sysfs` line can come before an event whose `wall_ns` is a few microseconds earlier. A transition held up by a
sleeping kworker (`scripts/smoke-blocked.sh`, same kernel) reports the blocking thread with its stack and the kernel's
reason (`hold`), then an empty list once it is released:

```json
{"event":"blocked","wall_ns":1798640358394218088,"patch":"test_klp_callbacks_demo","target":"patched","transition_ms":2000,"tasks":[{"pid":63,"tid":63,"comm":"kworker/3:1+events","patch_state":0,"wchan":"msleep","stack":["msleep+0x2d/0x50","busymod_work_func+0x35/0x70 [test_klp_callbacks_busy]","process_one_work+0x184/0x3a0","worker_thread+0x18b/0x330","kthread+0xef/0x120","ret_from_fork+0x44/0x70","ret_from_fork_asm+0x1b/0x30"],"run_state":"D","hold":{"reason":"sleeping_in","function":"busymod_work_func","source":"kernel"}}]}
{"event":"blocked","wall_ns":1798640362447994588,"patch":"test_klp_callbacks_demo","target":"patched","transition_ms":0,"tasks":[]}
```

| Event | When | Fields |
| --- | --- | --- |
| `start` | first line | `version`, `kernel`, `wall_ns` |
| `probe` | once per probe | `function`, `program`, `on_return`, `attached`, `error` if it failed |
| `klp` | a probed function ran | `function`, `ts_ns`, `wall_ns`, `pid`, `tid`, `comm`; `target` for `klp_init_transition`, `ret` for the return of `klp_enable_patch`, `replace` for its entry (the patch is cumulative; absent when it could not be read), `checks` for a step that closes a transition (the kernel's verdicts on tasks since klp-watch attached) |
| `transition` | a transition ended (right after the step that ended it) | `target`, `result`, `duration_ns`; with eBPF `passes` and `checks` (`switched`, `running`, `unreliable`, `sleeping`, `other`) during it, and in `checks` how the tasks were switched, `switches` (`check`, `self`, `exit`, `forced`), where the switch probes attach |
| `replaced` | agent only: patches left sysfs while a newer cumulative patch was present (with eBPF on any kernel with BTF; without it from Linux 6.11, which shows `replace` in sysfs) | `patch`, `replaced`, `returned` (`<object>/<function>,<sympos>` returned to original code) |
| `sysfs` | a patch under `/sys/kernel/livepatch` appeared, changed or went away | `patch`, `present`, `enabled`, `transition` |
| `blocked` | the tasks holding up a transition changed, or the kernel's reason arrived for one | `patch`, `target`, `transition_ms`, `tasks` (`pid`, `tid`, `comm`, `patch_state`, `wchan`, `stack`, `run_state`, `hold`) |
| `trampoline` | a patch changed state while tasks slept under a BPF trampoline (stacks are read at the change; where `/proc/kallsyms` lists BPF symbols, only when it lists a trampoline) | `patches`, `effect` (`stall` or `hidden-caller`, when known for this kernel), `tasks` (`pid`, `tid`, `comm`, `traced`, `stack`) |
| `alert` | agent only: a condition fired or resolved, or a kernel event that is an alert by itself | `severity`, `code`, `patch`, `message`, `state` (`firing`, `resolved`, `event`) |
| `stop` | last line | `events`, `drops` (events lost because the ring buffer was full), `drops_unknown` (only when true: the last read of the drop counter failed, so `drops` is a lower bound), `malformed` |

Times: `ts_ns` is `CLOCK_MONOTONIC` from the kernel at the moment the probe fired, so differences between events are
exact durations. `wall_ns` is the same moment as wall time (nanoseconds since the Unix epoch): `ts_ns` plus the
realtime-minus-monotonic offset, sampled each time events are read. Probes on functions fire on entry, so a `sysfs`
line printed with a `klp_complete_transition` event can still show the old state; the next poll shows the new one.

Blocking tasks: during a transition the kernel keeps a state for every thread in
`/proc/<pid>/task/<tid>/patch_state`. A thread blocks the transition while its state is not yet the target (0 while
patching, 1 while unpatching). klp-watch reads every thread once a transition has run for `--blocked-after-ms`,
prints a `blocked` line when the set changes, and a final one with an empty list when the transition ends. With
eBPF, a task whose reason in the last line was inferred is printed once more when the kernel's own reason for it
arrives, which happens when klp-watch starts in the middle of a held transition.
Each task carries `hold`, why it holds the transition: `reason` is `running`, `sleeping_in` (with `function`, a
function the transition changes), `unreliable_stack` or `unknown`, and `source` says where the reason came from.
With eBPF it is `kernel`: two probes on `klp_check_and_switch_task` keep the kernel's verdict from its last try to
switch each task, which it makes about once a second, and a verdict from before the transition began is ignored.
Without eBPF, or on kernels without that function (mainline 5.15 and older), it is `inferred` from `/proc`: the
scheduler state, then the task's stack, read for each task that holds the transition (the wait channel if the
stack cannot be read); the stack is printed only with `--stacks`. Only the kernel can say a stack is unreliable.
Reading every thread costs about 20 us per thread (1.27 s with 64,000 threads on a 4-vCPU guest), so the reads are
spaced to take at most 10% of one CPU, and between two reads the last one stands in. The first read of a new
transition is never delayed.
`klp_try_complete_transition` events count the kernel's attempts to finish; a growing count with no
`klp_complete_transition` is a stuck patch.

Probed functions are listed once, in [`klp-watch-common/src/lib.rs`](klp-watch-common/src/lib.rs). On kernels where
a function is missing or inlined, its `probe` line says `"attached":false` and klp-watch keeps going.

## Tests

```bash
cargo test -p klp-watch-core -p klp-watch-common   # doctor, status, alerts, notifications, output, sysfs; no root
```

The kernel test suite in [`tests/kernel/`](tests/kernel/README.md) checks klp-watch against the kernel's own
record of each transition (its log and sysfs), with and without eBPF, in a test VM:

```bash
sudo tests/kernel/run-tests.sh      # TAP output; see tests/kernel/README.md
```

The older acceptance scripts below also load modules, so run them in a test VM, never on a production host. Each exits non-zero unless
what it recorded is what it should be. The modules are the kernel's `livepatch-sample` (`samples/livepatch/`), the
selftest callback modules `test_klp_callbacks_busy` and `test_klp_callbacks_demo`
(`tools/testing/selftests/livepatch/test_modules/`, or `lib/livepatch/` before Linux 6.9), and
`scripts/klpw_fail.c`, a live patch whose target function does not exist so that it fails to enable. Build them
against your kernel's headers.

| Script | Checks |
| --- | --- |
| `scripts/smoke.sh` | trace of enabling and disabling `livepatch-sample`: init, start, complete in order, return 0, sysfs agrees, nothing dropped |
| `scripts/smoke-blocked.sh` | a transition held open: the blocking kworker is named, the release reported, the transition completes |
| `scripts/check-status.sh` | `status` exit codes through no patch, settled, mid-transition, past the stall limit, released, disabled with its module loaded, cleaned up |
| `scripts/check-agent.sh` | agent alerts and journal priorities, metrics and the JSON log, including a forced transition and a failed enable (run on a fresh boot) |
| `scripts/check-noebpf.sh` | the agent with `--no-ebpf`: no kernel events, but status alerts, blocking tasks with stacks, and the eBPF metric at 0 |
| `scripts/check-doctor.sh` | doctor as root, as a user and with `--no-attach`: exit codes, all probes attached and detached again, quirks against the kernel version and config; with `LOCKDOWN=1`, lockdown confidentiality turns every probe off and polling is recommended (reboot after) |
| `scripts/check-notify.sh` | webhook (generic, Slack, Teams) and mail delivery against a local receiver and a fake sendmail; no webhook URL in any output |

Tested kernels: [`docs/results.md`](docs/results.md). Oracle Ksplice does not use the kernel's live patch
interface, so klp-watch does not see Ksplice updates.

## Not yet

- The patch name inside kernel events (today it comes from the `sysfs` and `blocked` lines).

The order of the work is in [`ROADMAP.md`](ROADMAP.md). To report a bug or a kernel result, or to send a change, see
[`CONTRIBUTING.md`](CONTRIBUTING.md); security problems go through [`SECURITY.md`](SECURITY.md).
