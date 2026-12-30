# Kernel tests

These tests check klp-watch against the kernel's own record of each live patch transition, on a real kernel.
They load kernel modules, so run them as root in a throwaway virtual machine, never on a host you care about.

```bash
cargo build --release
sudo tests/kernel/run-tests.sh                 # both modes, every test
sudo tests/kernel/run-tests.sh --mode ebpf test-blocked
```

Without a test VM of your own, `scripts/kernel-tests-kvm.sh` makes one with KVM from a distribution's cloud image
(`scripts/kvm-guest.sh list` names the seven) and runs the suite in it:

```bash
scripts/kernel-tests-kvm.sh noble ./klp-watch out/ --mode both test-blocked
```

CI does the same with the release binary: on every push, Ubuntu 24.04 and five tests; every night and on tags, all
seven guests and every test.

The output is TAP version 13, one line per test and mode, ending with the totals:

```text
# pass:14 fail:0 declared-skip:0 probe-skip:0 xfail:0 xpass:0
```

Anything other than `fail:0 xpass:0` is a real result, and the run exits non-zero.

## What is checked, and against what

klp-watch is never asked what happened. The oracle (`oracle.py`) reads what the kernel recorded and compares
klp-watch's output with it:

- **The kernel log.** The livepatch core logs every step of a transition: "enabling patch", "initializing",
  "starting", "completing" and "reversing" a transition, "forcing", "canceling", "failed to enable". With dynamic
  debug on for `kernel/livepatch` (the runner turns it on and restores it), it also logs every task it could not
  switch and why ("is sleeping on function ..."). These are the lines the kernel's own livepatch selftests check.
- **sysfs**, read directly by the oracle.
- **The kernel's list of kprobes** (`/sys/kernel/debug/kprobes/list`) and **its count of eBPF program runs**
  (`run_cnt` in each program's fdinfo, with `kernel.bpf_stats_enabled` on for the test and restored after it),
  for the probe and ring buffer tests.

From those, three claims are tested:

| Claim | Check | Fails as |
| --- | --- | --- |
| Accurate | every event matches the kernel's step: same function, same direction, same order, within 10 ms of the kernel's log line; every enable has the return the kernel logged | `order`, `target`, `ret`, `timing` |
| Complete | every kernel step has its event and every event has its step; each transition shows at least one completion attempt; nothing dropped; every patch the kernel finished patching was reported present | `missing`, `extra`, `try-complete`, `complete`, `sysfs-seen` |
| Reconciled | `klp-watch status` equals sysfs for every patch and attribute, at each step; klp-watch's last view of each patch is what sysfs holds at the end; the task the kernel keeps finding on the patched function is the one klp-watch names | `reconcile-*`, `sysfs`, `blocked-identity` |

The probes stamp `CLOCK_MONOTONIC`; the kernel log stamps the printk clock, which runs at an offset that
changes with every boot (408 ms and 563 ms on two boots of the same guest). The offset is measured without
klp-watch: the harness reads `CLOCK_MONOTONIC` just before and after writing its own line into the kernel log, at
the start and the end of each test, and the oracle converts between the clocks from those two points. After that,
klp-watch's events land within a fraction of a millisecond of the kernel's lines. One line is not printed at its function's entry:
"enabling patch" comes after `klp_init_patch()` has looked up every patched symbol, which before about Linux 6.2
is a linear scan of kallsyms (19 to 35 ms on 5.15). The `klp_enable_patch` event is therefore checked against a
window from the harness's own insmod line to the kernel's line.

The conversion needs the two clocks to keep a steady rate. While NTP (systemd-timesyncd, chrony) corrects the
clock, the kernel slews `CLOCK_MONOTONIC` and the printk clock does not follow: on a Debian 13 guest, from about
40 s after boot, `CLOCK_MONOTONIC` moved 31 ms against the printk clock in 45 s while `CLOCK_MONOTONIC_RAW` stayed
within 1 ms. So the runner waits (up to five minutes) until the two drift apart by less than 100 ppm over 20 s
before the first test, and a test during which they drift more than 2 ms fails as `clock`, the instrument's
condition, not as `timing`.

That wait covers the slew after boot, but time sync keeps correcting during a run: on an Ubuntu 24.04 guest
`CLOCK_MONOTONIC` moved up to 10 ms against the printk clock in 20 s with systemd-timesyncd on, and under 0.4 ms
with it off. Test guests should therefore run with time sync off from boot (`systemctl disable systemd-timesyncd`,
or chronyd); the TAP header records whether it was on. A single mark can also land late in the log when its vCPU
is preempted between reading the clock and writing the line, so each calibration point is three marks in a row and
the oracle takes the one whose offset is the median.

Every test runs twice: with eBPF (`klp-watch`, the trace) and without it (`klp-watch agent --no-ebpf`). Without
eBPF there are no kernel events, so only the reconciliation and blocking-task checks apply, and the oracle
checks that no event line appears.

The test patches are the kernel's own: `test_klp_livepatch`, `test_klp_atomic_replace`, `test_klp_callbacks_demo`,
`test_klp_callbacks_busy` and `test_klp_callbacks_mod` from `tools/testing/selftests/livepatch/test_modules`
(`lib/livepatch` before Linux 6.9). `modules.sh` fetches them from git.kernel.org for the running kernel's release
series and builds them against its headers; no kernel source is kept in this repository. It keeps what it fetched
per tag in `~/.cache/klpw-test-sources` (`KLPW_SOURCES_CACHE`), each file with its sha256 at fetch time, so a
later run on the same machine needs no network; for throwaway guests, copy that folder in from the host. A path the
tag does not have is not retried; a failed download is retried for about five minutes and then reported with curl's
error, and the runner's `Bail out!` line carries it. One patch module of our own is built with them: `klpw_fail.c`,
a live patch whose target function does not exist, so `klp_enable_patch()` fails at the symbol lookup.

## Tests

| Test | What happens |
| --- | --- |
| `test-quiet` | nothing: klp-watch must report nothing (negative control) |
| `test-enable-disable` | one patch enabled, disabled, unloaded |
| `test-blocked` | a transition held by a busy kworker, then released |
| `test-reverse` | a patching transition reversed half way by disabling the patch |
| `test-atomic-replace` | a cumulative patch replaces an earlier one |
| `test-cves` | `klp-watch cves` through a patch's life, with a made-up mapping: not loaded, applying while a busy kworker holds it, in force, disabled or replaced with its module still loaded, and unloaded; the state and the exit status at each step |
| `test-replaced` | a cumulative patch replaces one that changes a function it does not: `status --json` lists the old patch's function entries, and the agent prints one `replaced` line naming the old patch and the function returned to its original code: with eBPF on every kernel (the enable's `klp` line carries `replace: true`), without it only where sysfs has `replace` (Linux 6.11 and later), and none elsewhere |
| `test-enable-fails` | a patch whose pre-patch callback fails, so the kernel cancels it |
| `test-start-mid-transition` | klp-watch started while a transition is already held |
| `test-enable-nosymbol` | a patch naming a function the kernel does not have (`klpw_fail`): the enable fails before any transition |
| `test-enable-stack` | a patch (`klpw_flap`) whose enable sleeps and wakes for 0.4 s while klp-watch looks for tasks under a BPF trampoline, 15 times: the kernel must log no warning, which it does when the enabling thread's stack is read while it runs (eBPF only) |
| `test-enable-busy` | a second patch loaded while a transition is held: the kernel refuses it with -EBUSY and logs nothing, so with eBPF klp-watch's enable and return events are the only record besides insmod's error |
| `test-probes` | the kernel's kprobe list holds exactly the probes klp-watch reports, live, each at its function's entry, and none once it stops |
| `test-agent-restart` | the agent killed and started again while a transition it reported as stalled is held: the restarted agent raises `transition-stalled` within 3 s, not after another `--stall-after`, and resolves it when the transition completes |
| `test-metrics` | the agent's textfile after a patch enabled and disabled, an enable that fails in a pre-patch callback, and a transition held, reversed and released: each counted in `klp_watch_transition_duration_seconds` by target and result (with eBPF) or as ended (without), and the pending-task gauge above 0 only while the transition is held; one `transition` line for each, with eBPF passes (more than one for the held transition) and, where the hold probes attach, the busy kworker's sleeping verdict in the line and in `klp_watch_task_checks_total`; where the switch probes attach, `switches` in every line with verdicts, its `check` and `self` adding up to the switched verdicts exactly, none forced, at least one task switched in each completed transition, and every route in `klp_watch_task_switches_total` |
| `test-forced` | a held transition forced by the administrator: the force reported where the kernel logs it, the transition's end, and the patch gone once disabled. Runs only with `--fresh-boot`, as the last test of its boot, because before Linux 5.18 the kernel keeps a forced patch's module until reboot |
| `test-transition-age` | a held transition loaded between two of the agent's status rounds, 5 s apart: with eBPF the agent dates it from the kernel's start, and `status` with a fresh clock of its own reports the agent's age |
| `test-two-builds` | eBPF only, and only with a second build (`KLPW_OTHER_BIN`): both builds report the same events, threads, arguments, verdict counts and holders over the same transitions |
| `test-status-state` | `status` during a transition held past `--stall-after`: as user nobody, who cannot write the default state file, it exits WARNING with `state-unwritable`; as root with a state file the same transition becomes `transition-stalled` (polling mode only) |
| `test-module-loading` | a live patch module (`klpw_slow`) whose init waits 3 s before it enables its patch: while the module is still loading, neither `status` nor the agent may report it as a module without a patch; once the patch is disabled with the module left loaded, both must (polling mode only) |
| `test-notify-hang` | the agent's webhook accepts and never answers, and its sendmail never exits, while a transition is held past `--stall-after` and released: `transition-stalled` is raised and resolved on time all the same, the webhook is given up after 15 s and sendmail stopped after 30 s, each failure logged without the URL, and no child process is left |
| `test-no-btf` | a held transition with the kernel's BTF hidden in klp-watch's own mount namespace: the hold probes report themselves not attached for want of BTF, the other probes attach, and the holder is named with a reason inferred from `/proc`, never one marked as the kernel's (eBPF only) |
| `test-task-churn` | a held transition while four loops start and end short-lived processes, so every scan meets tasks that vanish as they are read: klp-watch names the kernel's holder, reports the release and exits 0 |
| `test-sysfs-churn` | one patch enabled, disabled and removed 20 times while `status --json` runs over and over: every run exits 0 to 2, prints valid JSON and never lists a patch with an unknown state; klp-watch reports every step |
| `test-ring-pressure` | klp-watch is stopped while `klpw_fail` is loaded until its programs ran more often than the ring holds; every run must be an event or a counted drop (eBPF only) |

Each test has 300 s; a test that needs longer says so in its header (`# klpw-timeout: S`). `test-ring-pressure`
takes 900 s, because filling the ring needs about 2,500 failed loads (104 ms each on 5.15).

On x86, a kprobe placed at a function's entry sits after the function's first instruction when that instruction is
`ENDBR64` or the 4-byte no-op the kernel writes over an `ENDBR64` that no indirect call needs
(`arch_adjust_kprobe_addr()`), and the kernel then lists it at `+0x4`. Whether a function starts that way depends
on the kernel's configuration and on the function. `test-probes` therefore reads each probed function's first
four bytes from the running kernel (`/proc/kcore`) and expects `+0x4` exactly where they are one of the two,
`+0x0` elsewhere; any other offset fails.

## Known gap: a function the compiler inlined

A kprobe fires only when the out-of-line copy of a function runs. `klp_reverse_transition()` starts the reversed
transition by calling `klp_start_transition()`, and on Ubuntu's 7.0.0-44-generic that call is inlined: the
function has no call to `klp_start_transition`, and the "starting unpatching transition" line is printed from
`klp_reverse_transition.cold`. klp-watch therefore reports the reversal but not the start that follows it.
`test-reverse` reads the running kernel's machine code (`/proc/kcore`): where the call is inlined it expects
exactly that one missing step (`xfail`) and fails on anything else; where it is a real call, it must pass.
Tracepoints for live patch transitions in the kernel would close this gap.

## Outcomes

| Line | Counts as |
| --- | --- |
| `ok` | pass |
| `not ok` | fail |
| `ok ... # SKIP (declared)` | the test said in advance that it does not apply (`ebpf_only`, `needs_kernel`, `needs_fresh_boot`) |
| `ok ... # SKIP (probe)` | what the test needs did not happen this time, for example a transition finished before it could be held |
| `ok ... # SKIP` with no kind | **fail**: a test that gives up for a reason it never declared is a hole |
| `not ok ... # TODO` | known failure (`xfail`) |
| `ok ... # TODO` | **fail** (`xpass`): a known failure started passing, so remove the marker |

The harness needs `python3` 3.6 or later (the oldest among the supported distributions: openSUSE Leap 15.6,
3.6.15).

The runner refuses to start (`Bail out!`) rather than report a pass it cannot stand behind: not root, not a
virtual machine, the oracle's self-test fails, `klp-watch doctor` says the mode cannot work, dynamic debug cannot
be turned on, a live patch or test module is already loaded, the modules were built for another kernel, or
the clocks do not settle (see above). After
every test it checks that nothing is left loaded; a test that leaks fails, and a leak it cannot clean up stops the
run, so no later test starts dirty. The header records the klp-watch version and binary hash, the harness commit,
the kernel and the module sources' hash.

## Writing a test

Use only `lib.sh`. The rules come from the kernel's own `klp-write-tests.txt` and from what went wrong in our
earlier labs:

- **Watch it fail.** A test is not finished until it has failed for the reason it exists: break the behaviour
  it guards (in klp-watch, or in the input to the oracle) and see it fail at the named check, then restore it and
  see it pass. A sabotage that does not apply, or that stops the build, proves nothing; the commit says which
  sabotage was used.
- **Premise before result.** Check that the thing under test happened: the patch really runs (`/proc/cmdline`),
  the transition really was held, the kernel really logged the reversal. Otherwise a test can pass on nothing.
- **Never a pass on nothing.** If the situation could not be produced this time, `probe_skip` with the reason.
- **The kernel decides.** Expectations come from the kernel log and sysfs, never from klp-watch's own output.
- **Clean start, clean end.** A test loads what it needs and removes it; nothing is shared between tests.
- **Wait for state, not for time.** Use `loop_until` on the state you need; a fixed sleep only where klp-watch's
  poll interval is the point.
- **Say what a failure means.** The header comment names what an operator would be told wrongly if the test
  failed.
- One scenario per test, and the commit that adds a test says how it was verified.

The oracle itself is tested first: `python3 oracle.py self-test` feeds it a correct transition and one
mutation per check (a dropped event, a swapped pair, an extra event, a late event, a wrong return, a wrong
direction, a missing completion attempt, a drop counter, a drop count marked unknown, a stale sysfs view; for the
probe, ring and failed-enable checks, a missing, repeated, disabled or leaked kprobe, a kprobe off its entry
(`+0x4` without `ENDBR64`, `+0x0` with it, `+0x8`, no offset), drops not reported or not
adding up, and a failed enable reported as applied), and each must fail at its own check. The runner bails out if
it does not.
