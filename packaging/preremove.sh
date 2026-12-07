#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# Before removal (not before an upgrade): stop and disable the units so none is left pointing at a missing binary.
# dpkg passes "remove" or "purge" on removal and "upgrade" on an upgrade; rpm passes 0 on removal and 1 on an upgrade.
set -e
case "$1" in
	remove | purge | 0) ;;
	*) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl disable --now klp-watch.service klp-watch-status.timer >/dev/null 2>&1 || true
	systemctl stop klp-watch-status.service >/dev/null 2>&1 || true
fi
exit 0
