# Security

The klp-watch agent and trace run as root when they use eBPF, read kernel state, and can send alerts to webhooks
and mail. A fault in them can matter on every host they watch, so security reports come before other work.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 0.2.x | yes |
| older | no: please upgrade to the latest release |

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through GitHub: the "Report a
vulnerability" button on the Security tab of this repository. If you cannot use GitHub, mail kazuruuni@gmail.com
with "klp-watch security" in the subject.

A useful report has:

- the klp-watch version (`klp-watch --version`), the kernel (`uname -r`) and the distribution;
- the output of `klp-watch doctor --json`;
- the steps, or a proof of concept, and what an attacker gains.

We acknowledge a report within 7 days and keep the reporter informed. We aim to release a fix within 90 days, agree
the disclosure date with the reporter, and credit the reporter in the release notes unless they prefer not to be
named.

## In scope

- The agent and the trace: anything that lets an unprivileged user change what they do, read data through them that
  the user could not read otherwise, or crash or hang the host.
- The eBPF programs: anything that lets them change kernel state, pass kernel memory to user space beyond the
  arguments and return values they are meant to read, or slow the kernel noticeably.
- Notifications: a webhook URL or mail setting that appears in a log, the output, the metrics or the process list,
  or a request sent anywhere other than the configured targets.
- Files that klp-watch writes (textfile metrics, the JSON log): unsafe permissions, or a path that can be redirected
  through a symbolic link.
- Release artifacts: a binary that was not built from the tagged source.

## Out of scope

Faults in the kernel's live patching itself, or in a vendor's live patches. Please report those to the kernel's
live-patching list (live-patching@vger.kernel.org) or to the vendor.

## What klp-watch needs, by mode

| Mode | Privileges | What it touches |
| --- | --- | --- |
| `klp-watch status` | none | reads `/sys/kernel/livepatch`, `/sys/module` and the kernel taint |
| `klp-watch doctor` | root to attach the probes | attaches each probe and detaches it again at once |
| `klp-watch agent --no-ebpf` | root to see every task | polls sysfs and the `patch_state` of tasks |
| `klp-watch agent` and the trace | root | eBPF programs on thirteen probes on ten live patch functions that read their arguments and return values, in the two on `klp_check_and_switch_task` a task's thread id and the name of the function it sleeps in, and in the two on `klp_update_patch_state` a task's patch state; they write only their own maps, and the kernel verifies them before they run |

klp-watch only observes: it never enables, disables or changes a live patch. `contrib/systemd/klp-watch.service`
runs the agent with a capability bounding set. Webhook URLs are read from a file, which the administrator keeps at
mode 0600, never from the command line, and they are never logged.
