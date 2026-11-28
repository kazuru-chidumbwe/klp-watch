# klp-watch

klp-watch traces Linux kernel livepatch transitions with eBPF and prints one JSON line per event:
when a patch is enabled and what `klp_enable_patch` returned, which way a transition goes, when it
starts, how often the kernel retries it, and when it completes, is reversed, cancelled or forced.
While a transition is held up, it names the tasks holding it up and where they sleep. It only
observes; it never changes a patch.

It is written in Rust with [Aya](https://aya-rs.dev).

License: MIT or Apache-2.0 for user space; the eBPF program is dual MIT/GPL. See
[`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE) and [`LICENSE-GPL2`](LICENSE-GPL2).

## Try it

Needs Linux 5.8 or later with `CONFIG_LIVEPATCH`, root, Rust stable and nightly (with
`rust-src`), and [bpf-linker](https://github.com/aya-rs/bpf-linker). The prebuilt binaries on its
[releases page](https://github.com/aya-rs/bpf-linker/releases) are the easy way; `cargo install
bpf-linker` needs a matching LLVM with `llvm-config`.

```bash
git clone https://github.com/kazuru-chidumbwe/klp-watch.git
cd klp-watch
cargo build --release
sudo ./target/release/klp-watch
```

Leave it running and load or disable a livepatch in another terminal. Stop it with Ctrl-C or
SIGTERM.

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--poll-ms N` | 1000 | how often sysfs and task states are read |
| `--blocked-after-ms N` | 2000 | report blocking tasks once a transition has run this long |
| `--stacks` | off | add each blocking task's kernel stack |

## Output

Every line is a JSON object with an `event` field. `livepatch-sample` loaded and settled on Ubuntu
24.04 (6.8.0-147-generic), from a `scripts/smoke.sh` run with the nine `probe` lines left out:

```json
{"event":"start","version":"0.1.0","kernel":"6.8.0-147-generic","wall_ns":1795889302210514703}
{"event":"klp","function":"klp_enable_patch","ts_ns":2575605213309,"wall_ns":1795889302370739244,"pid":6339,"tid":6339,"comm":"insmod"}
{"event":"klp","function":"klp_init_transition","ts_ns":2575605371567,"wall_ns":1795889302370897502,"pid":6339,"tid":6339,"comm":"insmod","target":"patched"}
{"event":"sysfs","wall_ns":1795889302371273980,"patch":"livepatch_sample","present":true,"enabled":"0","transition":"1"}
{"event":"klp","function":"klp_start_transition","ts_ns":2575612247495,"wall_ns":1795889302377773434,"pid":6339,"tid":6339,"comm":"insmod"}
{"event":"klp","function":"klp_try_complete_transition","ts_ns":2575646352028,"wall_ns":1795889302411877945,"pid":6339,"tid":6339,"comm":"insmod"}
{"event":"sysfs","wall_ns":1795889302411978385,"patch":"livepatch_sample","present":true,"enabled":"1","transition":"1"}
{"event":"klp","function":"klp_complete_transition","ts_ns":2575873887826,"wall_ns":1795889302639413759,"pid":6339,"tid":6339,"comm":"insmod"}
{"event":"sysfs","wall_ns":1795889302639575753,"patch":"livepatch_sample","present":true,"enabled":"1","transition":"0"}
{"event":"klp","function":"klp_enable_patch","ts_ns":2575874046260,"wall_ns":1795889302639572195,"pid":6339,"tid":6339,"comm":"insmod","ret":0}
```

Here every task switched on the first attempt, so `insmod` completed the transition itself, 262 ms
after it started and before `klp_enable_patch` returned 0. Lines come out in the order klp-watch
handles them, so a `sysfs` line can come before an event whose `wall_ns` is a few microseconds
earlier. A transition held up by a sleeping
kworker (`scripts/smoke-blocked.sh`, same kernel) reports the blocking thread with its stack, then
an empty list once it is released:

```json
{"event":"blocked","wall_ns":1795889312109587736,"patch":"test_klp_callbacks_demo","target":"patched","transition_ms":2999,"tasks":[{"pid":4777,"tid":4777,"comm":"kworker/0:0+events","patch_state":0,"wchan":"msleep","stack":["msleep+0x2d/0x50","busymod_work_func+0x35/0x70 [test_klp_callbacks_busy]","process_one_work+0x184/0x3a0","worker_thread+0x18b/0x330","kthread+0xef/0x120","ret_from_fork+0x44/0x70","ret_from_fork_asm+0x1b/0x30"]}]}
{"event":"blocked","wall_ns":1795889315091651490,"patch":"test_klp_callbacks_demo","target":"patched","transition_ms":0,"tasks":[]}
```

| Event | When | Fields |
| --- | --- | --- |
| `start` | first line | `version`, `kernel`, `wall_ns` |
| `probe` | once per probe | `function`, `program`, `on_return`, `attached`, `error` if it failed |
| `klp` | a probed function ran | `function`, `ts_ns`, `wall_ns`, `pid`, `tid`, `comm`; `target` for `klp_init_transition`, `ret` for the return of `klp_enable_patch` |
| `sysfs` | a patch under `/sys/kernel/livepatch` appeared, changed or went away | `patch`, `present`, `enabled`, `transition` |
| `blocked` | the tasks holding up a transition changed | `patch`, `target`, `transition_ms`, `tasks` (`pid`, `tid`, `comm`, `patch_state`, `wchan`, `stack`) |
| `stop` | last line | `events`, `drops` (events lost because the ring buffer was full), `malformed` |

Times: `ts_ns` is `CLOCK_MONOTONIC` from the kernel at the moment the probe fired, so differences
between events are exact durations. `wall_ns` is the same moment as wall time (nanoseconds since
the Unix epoch): `ts_ns` plus the realtime-minus-monotonic offset, sampled each time events are
read. Probes on functions fire on entry, so a `sysfs` line printed with a `klp_complete_transition`
event can still show the old state; the next poll shows the new one.

Blocking tasks: during a transition the kernel keeps a state for every thread in
`/proc/<pid>/task/<tid>/patch_state`. A thread blocks the transition while its state is not yet
the target (0 while patching, 1 while unpatching). klp-watch reads every thread once a transition
has run for `--blocked-after-ms`, prints a `blocked` line when the set changes, and a final one
with an empty list when the transition ends. `klp_try_complete_transition` events count the
kernel's attempts to finish; a growing count with no `klp_complete_transition` is a stuck patch.

Probed functions are listed once, in [`klp-watch-common/src/lib.rs`](klp-watch-common/src/lib.rs).
On kernels where a function is missing or inlined, its `probe` line says `"attached":false` and
klp-watch keeps going.

## Tests

```bash
cargo test -p klp-watch-core -p klp-watch-common   # output, clocks, sysfs, blocking tasks; stable, no root
```

The kernel tests load modules, so run them in a test VM or lab machine, never on a production host.
Each exits non-zero unless the recorded JSON shows what it should.

- `scripts/smoke.sh` loads the kernel's `livepatch-sample`, disables it and unloads it. It checks
  that both transitions run init, start and complete in order, that `klp_enable_patch` returned 0,
  that sysfs shows the patch settled and then removed, and that nothing was dropped. Build the
  sample from `samples/livepatch/livepatch-sample.c` against your kernel's headers.

  ```bash
  MOD=/path/to/livepatch-sample.ko scripts/smoke.sh /tmp/klp-watch.jsonl
  ```

- `scripts/smoke-blocked.sh` holds a transition open with the kernel's livepatch selftest modules
  (`test_klp_callbacks_busy` and `test_klp_callbacks_demo` from
  `tools/testing/selftests/livepatch/test_modules/`, or `lib/livepatch/` before Linux 6.9). It
  checks that klp-watch names the blocking
  kworker, reports the release, and sees the transition complete.

  ```bash
  MODDIR=/path/to/test_modules scripts/smoke-blocked.sh /tmp/klp-watch-blocked.jsonl
  ```

Tested kernels: [`docs/results.md`](docs/results.md).

## Not yet

- The patch name inside kernel events (today it comes from the `sysfs` and `blocked` lines).
- Whether the patched version of a function is the one that runs.
