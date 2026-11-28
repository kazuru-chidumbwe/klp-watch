# Changelog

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
