# Roadmap

What klp-watch does next, in order. Dates are targets, not promises; the [CHANGELOG](CHANGELOG.md) records what
has shipped.

## Done

- 0.2.0: `status`, the agent (alerts, Prometheus metrics, webhooks and mail, with or without eBPF), Wazuh rules and a
  Grafana dashboard, on kernels 5.15 to 7.0.
- 0.3.0: `doctor` (what works on this kernel and why not); one statically linked x86_64 binary with a man page and
  an install guide; transition durations and transitions by result as metrics; an agent restart keeps the age of
  a stalled transition; a kernel test suite run on distribution kernels 5.14 to 7.0 in our own KVM guests.
- 0.4.0: why each task holds a transition, from the kernel's own verdict with eBPF; transitions dated from the
  kernel's start; .deb and .rpm packages; releases built by GitHub Actions from a tag with pinned toolchains, the
  same files from any build folder, build provenance attestations and CycloneDX SBOMs; the kernel suite in KVM
  guests in CI (one guest per push, all seven nightly and on tags).
- 0.5.0: `cves` (which CVEs the live patches on a host are said to fix, and whether each patch is in force); the eBPF
  programs in C, so klp-watch builds with stable Rust and clang; a container image of the release binary.

## What stays stable

From 0.4.0, the parts other tools read keep their names and meaning from one release to the next:

- **Exit statuses** of `status` (0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN) and of `doctor`.
- **Metric names and label names**, as the README lists them.
- **JSON lines**: each `event` kind and each field it carries, and the alert `code` values.
- **Command-line options**.

A release may add metrics, labels, fields, event kinds, alert codes and options, so a consumer must ignore what it
does not know. Renaming or removing any of the above is announced in the CHANGELOG at least one minor release
before it happens, and the old form is kept until then. Messages, hints and the human-readable output of `status`
and `doctor` are for people and may change in any release.

## Next (to early 2027)

1. **A public compatibility table.** The nightly kernel suite's results per distribution kernel, published.
2. **More metrics.** Progress while a transition runs.
3. **The patch name in kernel events**, read from the kernel's own records.
4. **Package repositories.** Launchpad PPA, Fedora COPR, openSUSE OBS and the AUR, then the official archives.
5. **More sources for `cves`.** Today it reads RPM changelogs and a mapping file.

## Later

6. **Fleet deployment.** An Ansible role, a Kubernetes DaemonSet and a Helm chart; the agent with `CAP_BPF` and
   `CAP_PERFMON` instead of full root.
7. **Transition timeline.** A timeline export for Perfetto.
8. **Upstream.** A small `klpstat` tool for the BPF tools collection, and kernel tracepoints for live patch events,
   so that watching live patches no longer depends on kprobes.

Ideas and requests are welcome as issues; see [CONTRIBUTING.md](CONTRIBUTING.md).
