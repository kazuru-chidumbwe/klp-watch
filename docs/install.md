# Installing klp-watch

Each release comes as a .deb, an .rpm and a tarball. All three hold the same statically linked x86_64 binary, its
man page, systemd units and monitoring files, so the same steps work on Ubuntu, Debian, RHEL and its rebuilds, and
SUSE. Use a package where you can: your package manager then knows every file and removes them all. All commands run
as a user with sudo.

## 1. Download and check

```bash
V=0.4.1
R=https://github.com/kazuru-chidumbwe/klp-watch/releases/download/v$V
# a package (pick the one for your distribution) and its checksums
curl -fLO $R/klp-watch_$V-1_amd64.deb      # Debian, Ubuntu
curl -fLO $R/klp-watch-$V-1.x86_64.rpm     # RHEL and its rebuilds, SUSE
curl -fLO $R/SHA256SUMS-packages
sha256sum --ignore-missing -c SHA256SUMS-packages
# or the tarball and its checksum
curl -fLO $R/klp-watch-$V-x86_64-linux.tar.gz
curl -fLO $R/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

`sha256sum -c` must print `OK` for each file you downloaded; stop if it does not.

Each release file also carries a build provenance attestation from the release workflow, and the
release has CycloneDX SBOMs (`klp-watch-$V.cdx.json` for user space, `klp-watch-$V-ebpf.cdx.json` for the eBPF
program), attested against the tarball. With the GitHub CLI, this checks that a file was built by this
repository's release workflow from the tagged commit:

```bash
gh attestation verify klp-watch-$V-x86_64-linux.tar.gz --repo kazuru-chidumbwe/klp-watch
```

## 2. Install

**From a package.** Nothing is enabled or started; step 4 chooses how klp-watch runs.

```bash
sudo apt install ./klp-watch_$V-1_amd64.deb                              # Debian, Ubuntu
sudo dnf install ./klp-watch-$V-1.x86_64.rpm                             # RHEL and its rebuilds
sudo zypper install --allow-unsigned-rpm ./klp-watch-$V-1.x86_64.rpm     # SUSE
klp-watch --version
```

The units go to `/usr/lib/systemd/system/`, the logrotate file to `/etc/logrotate.d/klp-watch`, and the examples
(notification drop-in, Prometheus rules, Grafana dashboard, Wazuh files) to `/usr/share/klp-watch/`.

**From the tarball.**

```bash
tar xzf klp-watch-$V-x86_64-linux.tar.gz
cd klp-watch-$V-x86_64-linux
sudo install -m 0755 bin/klp-watch /usr/bin/klp-watch
sudo install -D -m 0644 share/man/man1/klp-watch.1 /usr/share/man/man1/klp-watch.1
klp-watch --version
```

The steps below name each file's place for both: the package's path first, the tarball's (`contrib/...`) second.

## 3. Check what works on this host

```bash
sudo klp-watch doctor
```

`doctor` says whether the kernel has live patch support, whether the eBPF probes attach, and what to change if they
do not. Exit status 0 means the eBPF agent works and nothing needs attention. Without eBPF the agent still runs
and polls sysfs; the README's "With or without eBPF" table lists what each setup sees.

## 4. Choose how to run it

Use one of the two, not both: they write the same metrics file.

**The agent** (always on: alerts in the journal, metrics, a JSON log, optional webhooks and mail). From the tarball,
first install the unit and the logrotate file (the package has both in place):

```bash
sudo install -m 0644 contrib/systemd/klp-watch.service /etc/systemd/system/klp-watch.service
sudo install -m 0644 contrib/logrotate/klp-watch /etc/logrotate.d/klp-watch
sudo systemctl daemon-reload
```

Then, for both:

```bash
sudo systemctl enable --now klp-watch.service
systemctl status klp-watch.service
sudo journalctl -u klp-watch.service -n 20
```

**The status check every minute** (no eBPF, and the unit keeps no capabilities; the result is the unit's state, the journal
line and the metrics). From the tarball, first:

```bash
sudo install -m 0644 contrib/systemd/klp-watch-status.service contrib/systemd/klp-watch-status.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

Then, for both:

```bash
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

- Webhooks (Slack, Microsoft Teams, any JSON endpoint) and mail: the drop-in
  `/usr/share/klp-watch/systemd/notify.conf` (`contrib/systemd/klp-watch.service.d/notify.conf`); the steps are in
  its header and in the README's "Notifications".
- Prometheus alert rules: `/usr/share/klp-watch/prometheus/klp-watch.rules.yml` (`contrib/prometheus/`).
- Grafana dashboard: `/usr/share/klp-watch/grafana/klp-watch.json` (`contrib/grafana/`).
- Wazuh: `/usr/share/klp-watch/wazuh/` (`contrib/wazuh/`).

**Distribution notes.** These steps are tested on Ubuntu 22.04, 24.04 and 26.04, Debian 12 and 13, Rocky Linux 9
and openSUSE Leap 15.6.

- Ubuntu 22.04 and Debian 12: `systemctl show -p FragmentPath klp-watch.service` names
  `/lib/systemd/system/klp-watch.service`. On these releases `/lib` is `/usr/lib`, so it is the package's unit.
- openSUSE: the packages are not signed (the attestation in step 1 is the check), hence `--allow-unsigned-rpm`.
  zypper may also print warnings about repository metadata; they concern its repositories, not the package.
- None of the packages creates `/var/lib/prometheus/node-exporter`. Without that folder the units write no metrics
  file; install node_exporter first, or point `--textfile` at its folder as in step 4.

## 6. Before you rely on it

Each check below says what a working setup shows. Do them once after installing, and again after any change to the
units, the drop-in or the monitoring side.

1. **The binary.** `klp-watch --version` prints the release you installed.
2. **The host.** `sudo klp-watch doctor; echo $?` prints 0. Anything else names what to change; with the status
   timer instead of the agent, eBPF findings do not matter.
3. **The agent runs** (agent only). `systemctl is-active klp-watch.service` prints `active`, and
   `sudo journalctl -u klp-watch.service -n 20` shows the agent's start line and no line saying the agent could not
   write its metrics or its JSON log.
4. **The metrics.** On the host:

   ```bash
   grep -E '^klp_watch_(agent_up|agent_ebpf|status) ' /var/lib/prometheus/node-exporter/klp-watch.prom
   ```

   shows `klp_watch_agent_up 1` (agent only), `klp_watch_agent_ebpf 1` (0 means the agent only polls sysfs; see
   step 2) and `klp_watch_status 0` on a host with no patch in trouble. In Prometheus, the query
   `klp_watch_status_time_seconds` returns one series per host, and its value moves on every round.
5. **The Prometheus rules.** In the folder that holds the rules and their tests:

   ```bash
   promtool check rules klp-watch.rules.yml
   promtool test rules klp-watch.rules.test.yml
   ```

   Both print `SUCCESS`. The rules then show under Alerts in Prometheus, inactive.
6. **Notifications** (agent with webhooks or mail). Send one test message to every target, with the same targets
   the drop-in gives the agent:

   ```bash
   sudo klp-watch agent --notify-test --webhook-file /etc/klp-watch/webhooks
   echo $?
   ```

   If the drop-in also sends mail, add the same `--mail-to` address; mail goes through `/usr/sbin/sendmail`, so on a
   host without it the mail target fails. Each target gets a line, `sent` or `failed` with the reason (the webhook's
   URL is never printed), and the exit status is 0 only when every target accepted the message. Check that it
   arrived: in Slack, Teams and mail it reads "[OK] <host>: klp-watch test notification; no action needed", and a
   generic webhook receives the alert as JSON with `"code":"notify-test"`. This test runs outside the unit; the unit's
   own network access comes from the drop-in (`PrivateNetwork=no`), and a send the agent cannot make is logged in
   the journal as `notify ... failed`.
7. **Wazuh** (agent with its JSON log). `sudo tail -n 3 /var/log/klp-watch/events.jsonl` shows JSON lines. On the
   manager, `/var/ossec/bin/wazuh-logtest` given the line below must report rule 100803 at level 12:

   ```json
   {"event":"alert","wall_ns":1,"severity":"critical","code":"transition-stalled","patch":"demo","message":"test","state":"firing","hint":"test"}
   ```

A real alert comes with the first live patch whose transition does not complete. Steps 4 to 7 check every path it
takes from the agent: the journal, the metrics and the rules on them, the notification targets, and Wazuh.

## Upgrade

**Package.** Install the new package as in step 2. A running agent is restarted on the new binary; the status
timer picks it up at its next run. If you changed `/etc/logrotate.d/klp-watch`, your copy is kept: dpkg asks before
it replaces it, and rpm saves the new file next to it as `.rpmnew`.

**Tarball.** Repeat steps 1 and 2 with the new version, then `sudo systemctl restart klp-watch.service` (the timer
picks up the new binary at its next run).

**From a tarball install to the package** (for example from 0.3.1, which had no package). Install the package as in
step 2. A running agent is restarted on the packaged binary, but your units in `/etc/systemd/system` still win over
the package's in `/usr/lib/systemd/system`, so later releases would change the binary and never the unit. Hand the
units over to the package:

```bash
sudo systemctl disable --now klp-watch.service      # or klp-watch-status.timer, whichever you run
sudo rm -f /etc/systemd/system/klp-watch.service \
	/etc/systemd/system/klp-watch-status.service /etc/systemd/system/klp-watch-status.timer
sudo systemctl daemon-reload
sudo systemctl enable --now klp-watch.service       # now the package's unit
systemctl show -p FragmentPath klp-watch.service    # /usr/lib/systemd/system/klp-watch.service
```

Your drop-in in `/etc/systemd/system/klp-watch.service.d/` applies to the package's unit as well: keep it if you
use notifications, delete the folder if not. `/etc/klp-watch/webhooks` is yours and stays. The package takes over
`/etc/logrotate.d/klp-watch` and keeps its content.

## Remove

**Package.** `sudo apt purge klp-watch`, `sudo dnf remove klp-watch` or `sudo zypper remove klp-watch`. The units
are stopped and disabled first, and the transition clock in `/run/klp-watch` is removed.

**Tarball.**

```bash
sudo systemctl disable --now klp-watch.service klp-watch-status.timer
sudo rm -f /etc/systemd/system/klp-watch.service /etc/systemd/system/klp-watch-status.service \
	/etc/systemd/system/klp-watch-status.timer /etc/logrotate.d/klp-watch \
	/usr/bin/klp-watch /usr/share/man/man1/klp-watch.1
sudo rm -rf /etc/systemd/system/klp-watch.service.d /run/klp-watch
sudo systemctl daemon-reload
```

For both, the JSON log in `/var/log/klp-watch`, the metrics file, and anything you created yourself
(`/etc/klp-watch/webhooks`, `/etc/systemd/system/klp-watch.service.d/`) are left for you to delete.
