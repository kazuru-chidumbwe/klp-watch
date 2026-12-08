#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# check-packages.sh PKGDIR VERSION [IMAGE...]: install, run and remove the packages built by package.sh in a fresh
# container of each distribution, with Docker. Without images it checks Debian 12 and 13, Ubuntu 22.04 and 24.04,
# Rocky Linux 9 and openSUSE Leap 15.6, the distributions of the kernel test suite. Exits non-zero if any fails.
#
# In each container: the package installs with the distribution's own tool; `klp-watch --version` reports VERSION;
# `klp-watch status` runs and exits 0 to 3; the binary, man page, units, logrotate file and monitoring files are where
# docs/install.md says; nothing is enabled; after removal the binary and units are gone and the config file follows
# the format's rule (dpkg keeps /etc/logrotate.d/klp-watch until purge, rpm saves a changed one as .rpmsave).
set -euo pipefail
DIR=$(cd "${1:?usage: check-packages.sh PKGDIR VERSION [IMAGE...]}" && pwd)
V=${2:?usage: check-packages.sh PKGDIR VERSION [IMAGE...]}
shift 2
IMAGES=("$@")
[ ${#IMAGES[@]} -gt 0 ] || IMAGES=(debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 rockylinux:9 opensuse/leap:15.6)
DEB=klp-watch_${V}-1_amd64.deb
RPM=klp-watch-${V}-1.x86_64.rpm
for f in "$DEB" "$RPM"; do [ -f "$DIR/$f" ] || { echo "check-packages: $DIR/$f missing" >&2; exit 1; }; done

# Runs inside the container; $1 is the package manager family.
read -r -d '' INNER <<'EOF' || true
set -eu
fam=$1 V=$2 DEB=$3 RPM=$4
# Ubuntu's container images are minimised: a dpkg rule drops man pages and most of /usr/share/doc on install, which
# a full Ubuntu system does not do. Remove the rule so the check sees what an ordinary install gets.
rm -f /etc/dpkg/dpkg.cfg.d/excludes
case $fam in
	deb) apt-get install -y -qq "/pkg/$DEB" > /tmp/install.log 2>&1 ;;
	dnf) dnf install -y -q "/pkg/$RPM" > /tmp/install.log 2>&1 ;;
	zypper) zypper --non-interactive -q install --allow-unsigned-rpm "/pkg/$RPM" > /tmp/install.log 2>&1 ;;
esac || { cat /tmp/install.log; echo "FAIL install"; exit 1; }
out=$(klp-watch --version)
[ "$out" = "klp-watch $V" ] || { echo "FAIL version: $out"; exit 1; }
set +e; klp-watch status > /tmp/status.txt 2>&1; rc=$?; set -e
[ $rc -le 3 ] || { cat /tmp/status.txt; echo "FAIL status exit $rc"; exit 1; }
for f in /usr/bin/klp-watch /usr/share/man/man1/klp-watch.1* /usr/lib/systemd/system/klp-watch.service \
	/usr/lib/systemd/system/klp-watch-status.service /usr/lib/systemd/system/klp-watch-status.timer \
	/etc/logrotate.d/klp-watch /usr/share/klp-watch/systemd/notify.conf \
	/usr/share/klp-watch/prometheus/klp-watch.rules.yml /usr/share/klp-watch/grafana/klp-watch.json \
	/usr/share/klp-watch/wazuh/klp-watch_rules.xml /usr/share/doc/klp-watch/LICENSE-MIT; do
	ls $f > /dev/null 2>&1 || { echo "FAIL missing $f"; exit 1; }
done
[ ! -e /usr/lib/systemd/system/klp-watch.service.d ] || { echo "FAIL notify drop-in is active"; exit 1; }
[ ! -e /etc/systemd/system/multi-user.target.wants/klp-watch.service ] || { echo "FAIL agent enabled"; exit 1; }
[ ! -e /etc/systemd/system/timers.target.wants/klp-watch-status.timer ] || { echo "FAIL timer enabled"; exit 1; }
case $fam in
	deb) apt-get remove -y -qq klp-watch > /tmp/remove.log 2>&1 ;;
	dnf) dnf remove -y -q klp-watch > /tmp/remove.log 2>&1 ;;
	zypper) zypper --non-interactive -q remove klp-watch > /tmp/remove.log 2>&1 ;;
esac || { cat /tmp/remove.log; echo "FAIL remove"; exit 1; }
for f in /usr/bin/klp-watch /usr/lib/systemd/system/klp-watch.service /usr/share/klp-watch/grafana/klp-watch.json \
	/usr/share/klp-watch /usr/share/doc/klp-watch; do
	[ ! -e $f ] || { echo "FAIL left after remove: $f"; exit 1; }
done
if [ "$fam" = deb ]; then
	apt-get purge -y -qq klp-watch > /dev/null 2>&1
	[ ! -e /etc/logrotate.d/klp-watch ] || { echo "FAIL logrotate file left after purge"; exit 1; }
fi
echo "OK status-exit=$rc"
EOF

fail=0
for img in "${IMAGES[@]}"; do
	case $img in
		debian:* | ubuntu:*) fam=deb ;;
		rockylinux:* | fedora:* | almalinux:*) fam=dnf ;;
		opensuse/*) fam=zypper ;;
		*) echo "check-packages: no package family for $img" >&2; exit 1 ;;
	esac
	if r=$(docker run --rm -v "$DIR:/pkg:ro" "$img" sh -c "$INNER" sh "$fam" "$V" "$DEB" "$RPM" 2>&1); then
		echo "$img: ${r##*$'\n'}"
	else
		echo "$img: FAILED"; echo "$r" | sed 's/^/    /'; fail=1
	fi
done
exit $fail
