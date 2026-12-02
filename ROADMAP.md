# Roadmap

What klp-watch does next, in order. Dates are targets, not promises; the [CHANGELOG](CHANGELOG.md) records what
has shipped.

## Done

- 0.2.0: `status`, the agent (alerts, Prometheus metrics, webhooks and mail, with or without eBPF), Wazuh rules and a
  Grafana dashboard, on kernels 5.15 to 7.0.
- `doctor`: what works on this kernel and why not (on `main`, in the next release).

## Next (to early 2027)

1. **Tests on real kernels in CI.** A kernel test suite run in KVM guests on every push, on distribution kernels
   from 5.14 to 7.0, and a public compatibility table.
2. **More metrics.** Transition duration as a histogram, transitions by result, and progress while a transition
   runs.
3. **eBPF probes in C (libbpf, CO-RE).** User space stays in Rust; distributions can then build klp-watch with their
   stable toolchains, and the patch name is read from the kernel's own records.
4. **Packages.** Launchpad PPA, Fedora COPR, openSUSE OBS and the AUR, then the official archives; man pages;
   signed releases with an SBOM.
5. **Vendor coverage report.** The CVEs a vendor says its loaded live patches fix, read from the vendor's own tools,
   always labelled as the vendor's statement.

## Later

6. **Fleet deployment.** An Ansible role, a Kubernetes DaemonSet and a Helm chart; the agent with `CAP_BPF` and
   `CAP_PERFMON` instead of full root.
7. **Transition diagnostics.** Why each task holds a transition up (running, sleeping in a patched function, or a
   stack the kernel cannot trust), and a timeline export for Perfetto.
8. **Upstream.** A small `klpstat` tool for the BPF tools collection, and kernel tracepoints for live patch events,
   so that watching live patches no longer depends on kprobes.

Ideas and requests are welcome as issues; see [CONTRIBUTING.md](CONTRIBUTING.md).
