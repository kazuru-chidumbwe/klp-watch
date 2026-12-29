#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# man.sh BINARY: print the klp-watch(1) man page, built from the binary's own --help texts, so the page always
# matches the program it ships with. The date is SOURCE_DATE_EPOCH when set (reproducible builds), else today.
set -euo pipefail
B=${1:?usage: man.sh BINARY}
V=$("$B" --version | awk '{print $2}')
D=$(date -u -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%Y-%m-%d)

# Escape text for roff: backslashes, and a leading dot or apostrophe that would read as a request.
esc() { sed -e 's/\\/\\e/g' -e "s/^\\([.']\\)/\\\\\\&\\1/"; }
section() {   # section TITLE ARGS...: the help text of `klp-watch ARGS --help`, kept as printed
	echo ".SH $1"
	echo ".nf"
	"$B" "${@:2}" --help | esc
	echo ".fi"
}

cat <<EOF
.TH KLP-WATCH 1 "$D" "klp-watch $V" "User Commands"
.SH NAME
klp-watch \\- watch Linux kernel live patches
.SH SYNOPSIS
.B klp-watch
.RI [ options ]
.br
.B klp-watch status
.RI [ options ]
.br
.B klp-watch agent
.RI [ options ]
.br
.B klp-watch doctor
.RI [ options ]
.br
.B klp-watch cves
.RI [ options ]
.SH DESCRIPTION
klp-watch reports which kernel live patches are loaded and enabled, whether a patch finished applying, which
tasks hold a transition up and where they sleep, and when a patch fails to enable, is forced, stalls, or is
disabled while its module stays loaded. It only observes; it never changes a patch.
.PP
.B status
is a one-shot check for monitoring systems and needs neither root nor eBPF.
.B agent
is an always-on service with alerts, Prometheus metrics and notifications; it uses eBPF when it may and polls
sysfs otherwise.
.B klp-watch
with no command traces live patch events as JSON lines.
.B doctor
says what works on this kernel and why not.
.B cves
lists the CVEs the live patches on the host are said to fix, and whether each patch is in force.
EOF
section "TRACE"
section "STATUS" status
section "AGENT" agent
section "DOCTOR" doctor
section "CVES" cves
cat <<'EOF'
.SH FILES
.TP
.I /sys/kernel/livepatch
the kernel's live patch state, read by every command
.TP
.I /run/klp-watch/status-state.json
when each transition was first seen, kept by
.B status
between runs
.TP
.I /var/lib/prometheus/node-exporter/klp-watch.prom
metrics for the node_exporter textfile collector (the shipped units)
.TP
.I /var/log/klp-watch/events.jsonl
the agent's JSON lines (the shipped unit); see contrib/logrotate/klp-watch
.SH SEE ALSO
.BR systemctl (1),
.BR journalctl (1),
.BR logrotate (8).
The README and contrib/ (systemd units, Prometheus rules, Grafana dashboard, Wazuh rules) at
https://github.com/kazuru-chidumbwe/klp-watch
EOF
