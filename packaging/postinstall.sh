#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# After install or upgrade: make systemd see the units. Nothing is enabled or started on a first install, because
# the agent and the status timer are alternatives and the agent needs root and a kernel that permits kprobes; the
# administrator chooses one (docs/install.md, step 4). On an upgrade a running agent is restarted on the new binary.
set -e
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	if systemctl is-active --quiet klp-watch.service 2>/dev/null; then
		systemctl try-restart klp-watch.service >/dev/null 2>&1 || true
	fi
fi
exit 0
