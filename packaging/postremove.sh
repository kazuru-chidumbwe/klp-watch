#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# After removal or upgrade: make systemd forget removed units. The JSON log in /var/log/klp-watch and the metrics
# file are data and are left in place, as docs/install.md says.
set -e
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
