#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Throwaway KVM guests of the seven distributions the kernel suite covers, from the vendors' cloud images, for CI
# and for anyone without a test VM. Run as a user that can open /dev/kvm; needs qemu-system-x86, qemu-utils,
# cloud-image-utils (cloud-localds) and curl.
#
#   kvm-guest.sh list                  the guest names
#   kvm-guest.sh up NAME               fetch and check the image, boot it, wait for cloud-init, turn time sync off,
#                                      reboot once (so the clocks run free from boot) and wait for ssh
#   kvm-guest.sh ssh NAME CMD...       run CMD in the guest as user t (passwordless sudo)
#   kvm-guest.sh down NAME             power the guest off
#
# KLPW_KVM_DIR holds images, guests and the ssh key (default ./kvm). SMP and MEM (MB) set the size.
set -euo pipefail
D=${KLPW_KVM_DIR:-$PWD/kvm}
SMP=${SMP:-4}
MEM=${MEM:-6144}

# name family port url-dir image checksum-file
GUESTS="
jammy    apt    2231 https://cloud-images.ubuntu.com/jammy/current        jammy-server-cloudimg-amd64.img    SHA256SUMS
noble    apt    2232 https://cloud-images.ubuntu.com/noble/current        noble-server-cloudimg-amd64.img    SHA256SUMS
resolute apt    2233 https://cloud-images.ubuntu.com/resolute/current     resolute-server-cloudimg-amd64.img SHA256SUMS
bookworm apt    2234 https://cloud.debian.org/images/cloud/bookworm/latest debian-12-generic-amd64.qcow2     SHA512SUMS
trixie   apt    2235 https://cloud.debian.org/images/cloud/trixie/latest  debian-13-generic-amd64.qcow2      SHA512SUMS
rocky9   dnf    2236 https://dl.rockylinux.org/pub/rocky/9/images/x86_64  Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 CHECKSUM
leap156  zypper 2237 https://download.opensuse.org/distribution/leap/15.6/appliances openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2 openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2.sha256
"

die() { echo "kvm-guest.sh: $*" >&2; exit 1; }
row() { echo "$GUESTS" | awk -v n="$1" '$1 == n' | grep . || die "unknown guest $1 (kvm-guest.sh list)"; }

ACT=${1:-}; NAME=${2:-}
[ "$ACT" = list ] && { echo "$GUESTS" | awk 'NF {print $1}'; exit 0; }
[ -n "$NAME" ] || die "usage: kvm-guest.sh up|ssh|down NAME"
r=$(row "$NAME") || exit 1
read -r _ FAMILY PORT URL IMG SUMS <<< "$r"
G=$D/guests/$NAME
mkdir -p "$D/img" "$G"
[ -f "$D/key" ] || ssh-keygen -q -t ed25519 -N '' -f "$D/key"
gssh() {
	ssh -q -i "$D/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
		-o BatchMode=yes -p "$PORT" t@127.0.0.1 "$@"
}
wait_ssh() {  # wait_ssh SECONDS
	local end=$((SECONDS + $1))
	until gssh true 2> /dev/null; do
		[ $SECONDS -lt $end ] || die "$NAME: no ssh after $1 s (console: $G/console.log)"
		sleep 3
	done
}
boot() {
	qemu-system-x86_64 -enable-kvm -cpu host -smp "$SMP" -m "$MEM" -name "$NAME" \
		-drive file="$G/disk.qcow2",if=virtio -drive file="$G/seed.iso",if=virtio,format=raw \
		-netdev user,id=n0,hostfwd=tcp:127.0.0.1:"$PORT"-:22 -device virtio-net-pci,netdev=n0 \
		-display none -serial file:"$G/console.log" -pidfile "$G/qemu.pid" -daemonize
}
stopped() {  # wait until the guest's QEMU has exited
	local pid; pid=$(cat "$G/qemu.pid" 2> /dev/null) || return 0
	for _ in $(seq 1 60); do kill -0 "$pid" 2> /dev/null || return 0; sleep 2; done
	kill "$pid" 2> /dev/null || true
}

fetch() {  # the image, once, checked against the vendor's checksum file
	[ -f "$D/img/$NAME.img" ] && return 0
	curl -sSfL --retry 3 --max-time 120 -o "$D/img/$NAME.sums" "$URL/$SUMS"
	local want alg
	case $SUMS in
	CHECKSUM) want=$(sed -n "s/^SHA256 ($IMG) = \([0-9a-f]*\)$/\1/p" "$D/img/$NAME.sums"); alg=sha256sum ;;
	SHA512SUMS) want=$(awk -v f="$IMG" '$2 == f {print $1}' "$D/img/$NAME.sums"); alg=sha512sum ;;
	SHA256SUMS) want=$(awk -v f="$IMG" '$2 == f || $2 == "*" f {print $1}' "$D/img/$NAME.sums"); alg=sha256sum ;;
	*) want=$(awk '{print $1; exit}' "$D/img/$NAME.sums"); alg=sha256sum ;;
	esac
	[ -n "$want" ] || die "$NAME: no checksum for $IMG in $URL/$SUMS"
	curl -sSfL --retry 3 --max-time 1800 -o "$D/img/$NAME.part" "$URL/$IMG"
	echo "$want  $D/img/$NAME.part" | $alg -c --quiet - || die "$NAME: $IMG does not match $SUMS"
	mv "$D/img/$NAME.part" "$D/img/$NAME.img"
	echo "$NAME: $IMG $alg $want" >&2
}

user_data() {
	cat <<-EOF
	#cloud-config
	users:
	  - name: t
	    sudo: ALL=(ALL) NOPASSWD:ALL
	    shell: /bin/bash
	    ssh_authorized_keys: [$(cat "$D/key.pub")]
	package_update: true
	EOF
	# The build tools for the test modules, then the headers of the running kernel. Where the repositories no
	# longer carry them (dnf, zypper), the kernel is updated with its headers, and the reboot below boots it.
	case $FAMILY in
	apt) cat <<-'EOF'
	packages: [build-essential, python3, make, gcc, flex, bison, libelf-dev, bc, curl]
	runcmd:
	  - [sh, -c, "apt-get install -y linux-headers-$(uname -r) > /var/log/klpw-headers.log 2>&1; touch /var/lib/klpw-ready"]
	EOF
	;;
	dnf) cat <<-'EOF'
	packages: [gcc, make, python3, flex, bison, elfutils-libelf-devel, bc, tar, curl]
	runcmd:
	  - [sh, -c, "{ dnf -y install kernel-devel-$(uname -r) || dnf -y install kernel kernel-devel; } > /var/log/klpw-headers.log 2>&1; touch /var/lib/klpw-ready"]
	EOF
	;;
	zypper) cat <<-'EOF'
	packages: [gcc, make, python3, flex, bison, libelf-devel, bc, tar, curl]
	runcmd:
	  - [sh, -c, "{ zypper -n in kernel-default-devel; [ -e /lib/modules/$(uname -r)/build ] || zypper -n in kernel-default kernel-default-devel; } > /var/log/klpw-headers.log 2>&1; touch /var/lib/klpw-ready"]
	EOF
	;;
	esac
}

case $ACT in
up)
	fetch
	rm -f "$G/disk.qcow2"
	qemu-img create -q -f qcow2 -F qcow2 -b "$D/img/$NAME.img" "$G/disk.qcow2" 20G
	user_data > "$G/user-data"
	printf 'instance-id: %s\nlocal-hostname: %s\n' "$NAME" "$NAME" > "$G/meta-data"
	cloud-localds "$G/seed.iso" "$G/user-data" "$G/meta-data"
	boot
	wait_ssh 600
	end=$((SECONDS + 1200))
	until gssh test -e /var/lib/klpw-ready 2> /dev/null; do
		[ $SECONDS -lt $end ] || die "$NAME: cloud-init did not finish in 1200 s"
		sleep 5
	done
	# The kernel suite needs the two clocks it compares to run free: no time sync from boot.
	gssh 'for u in systemd-timesyncd chronyd chrony ntpd ntp ntpsec; do sudo systemctl disable --now $u > /dev/null 2>&1; done; true'
	gssh 'sudo poweroff' > /dev/null 2>&1 || true
	stopped
	boot
	wait_ssh 600
	gssh '[ -e "/lib/modules/$(uname -r)/build" ]' ||
		die "$NAME: no headers for the running kernel $(gssh uname -r) ($(gssh 'tail -3 /var/log/klpw-headers.log'))"
	echo "$NAME up: $(gssh 'uname -r; . /etc/os-release; echo "$PRETTY_NAME"' | paste -sd' ')"
	;;
ssh)
	shift 2
	gssh "$@"
	;;
down)
	gssh 'sudo poweroff' > /dev/null 2>&1 || true
	stopped
	;;
*) die "unknown action $ACT" ;;
esac
