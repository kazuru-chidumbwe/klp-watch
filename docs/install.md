# Installing klp-watch

The release is one statically linked x86_64 binary with its man page, systemd units and monitoring files, so the
same steps work on Ubuntu, Debian, RHEL and its rebuilds, and SUSE. All commands run as a user with sudo.

## 1. Download and check

```bash
V=0.3.1
curl -fLO https://github.com/kazuru-chidumbwe/klp-watch/releases/download/v$V/klp-watch-$V-x86_64-linux.tar.gz
curl -fLO https://github.com/kazuru-chidumbwe/klp-watch/releases/download/v$V/SHA256SUMS
sha256sum -c SHA256SUMS
tar xzf klp-watch-$V-x86_64-linux.tar.gz
cd klp-watch-$V-x86_64-linux
```

`sha256sum -c` must print `OK` for the tarball; stop if it does not.

From 0.4.0 each release file also carries a build provenance attestation from the release workflow, and the
release has CycloneDX SBOMs (`klp-watch-$V.cdx.json` for user space, `klp-watch-$V-ebpf.cdx.json` for the eBPF
program), attested against the tarball. With the GitHub CLI, this checks that the tarball was built by this
repository's release workflow from the tagged commit:

```bash
gh attestation verify klp-watch-$V-x86_64-linux.tar.gz --repo kazuru-chidumbwe/klp-watch
```

## 2. Install the binary and the man page

```bash
sudo install -m 0755 bin/klp-watch /usr/bin/klp-watch
sudo install -D -m 0644 share/man/man1/klp-watch.1 /usr/share/man/man1/klp-watch.1
klp-watch --version
```

## 3. Check what works on this host

```bash
sudo klp-watch doctor
```

`doctor` says whether the kernel has live patch support, whether the eBPF probes attach, and what to change if they
do not. Exit status 0 means the eBPF agent works and nothing needs attention. Without eBPF the agent still runs
and polls sysfs; the README's "With or without eBPF" table lists what each setup sees.

## 4. Choose how to run it

Use one of the two, not both: they write the same metrics file.

**The agent** (always on: alerts in the journal, metrics, a JSON log, optional webhooks and mail):

```bash
sudo install -m 0644 contrib/systemd/klp-watch.service /etc/systemd/system/klp-watch.service
sudo install -m 0644 contrib/logrotate/klp-watch /etc/logrotate.d/klp-watch
sudo systemctl daemon-reload
sudo systemctl enable --now klp-watch.service
systemctl status klp-watch.service
sudo journalctl -u klp-watch.service -n 20
```

**The status check every minute** (no eBPF, and the unit keeps no capabilities; the result is the unit's state, the journal
line and the metrics):

```bash
sudo install -m 0644 contrib/systemd/klp-watch-status.service contrib/systemd/klp-watch-status.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now klp-watch-status.timer
systemctl list-timers klp-watch-status.timer
```

The unit runs as root and creates `/run/klp-watch` itself. To run the check as another user instead, for example
from Nagios, give that user a state folder that is created at every boot, or the check reports `state-unwritable`
and a stalled transition stays a warning:

```bash
echo 'd /run/klp-watch 0755 nagios nagios -' | sudo tee /etc/tmpfiles.d/klp-watch.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/klp-watch.conf
```

Both units write metrics to `/var/lib/prometheus/node-exporter/klp-watch.prom` when that folder exists. If
node_exporter's textfile collector reads another folder, change `--textfile` with `sudo systemctl edit --full` on
the unit.

## 5. Alerts and dashboards

- Webhooks (Slack, Microsoft Teams, any JSON endpoint) and mail: `contrib/systemd/klp-watch.service.d/notify.conf`;
  the steps are in its header and in the README's "Notifications".
- Prometheus alert rules: `contrib/prometheus/klp-watch.rules.yml`.
- Grafana dashboard: `contrib/grafana/klp-watch.json`.
- Wazuh: `contrib/wazuh/`.

[TBD (task P4): distribution notes found while walking this guide on fresh Ubuntu, Rocky Linux and openSUSE Leap
guests.]

## Upgrade

Repeat steps 1 and 2 with the new version, then `sudo systemctl restart klp-watch.service` (the timer picks up the
new binary at its next run).

## Remove

```bash
sudo systemctl disable --now klp-watch.service klp-watch-status.timer
sudo rm -f /etc/systemd/system/klp-watch.service /etc/systemd/system/klp-watch-status.service \
	/etc/systemd/system/klp-watch-status.timer /etc/logrotate.d/klp-watch \
	/usr/bin/klp-watch /usr/share/man/man1/klp-watch.1
sudo rm -rf /etc/systemd/system/klp-watch.service.d
sudo systemctl daemon-reload
```

The JSON log in `/var/log/klp-watch` and the metrics file are left for you to delete.
