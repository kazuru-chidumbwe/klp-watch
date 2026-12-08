#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# After removal or upgrade: make systemd forget removed units. On removal (not on an upgrade) also remove
# /run/klp-watch, the transition clock the units keep between runs; it is state, not data, and nothing else removes it
# before the next boot. dpkg passes "remove" or "purge" on removal and "upgrade" on an upgrade; rpm passes 0 on
# removal and 1 on an upgrade. The JSON log in /var/log/klp-watch and the metrics file are data and are left in
# place, as docs/install.md says.
set -e
case "$1" in
	remove | purge | 0) rm -rf /run/klp-watch ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
