#!/bin/bash
# Runs our unit for the drivers of graphics processors, as on a firewall with a card of AMD
# that was started without graphics. debian-vm.sh runs this in a virtual machine.
set -euo pipefail
cd "$(dirname "$0")/../.."
# With set -e, a command after ! never fails.
without() { if grep "$@"; then return 1; fi; }
trap 'journalctl -u kvguard-graphics --no-pager | tail -40' ERR
install -Dm755 -t /usr/lib/kvguard kvguard-update packaging/files/graphics
install -m644 packaging/units/kvguard-graphics.service /etc/systemd/system/
install -m644 packaging/files/modprobe.conf /usr/lib/modprobe.d/ngfw.conf
mkdir -p /etc/kvguard
echo "console=ttyS0 nomodeset" >/etc/kvguard/cmdline
echo "UUID=$(findmnt -no UUID /) / ext4 defaults 0 1" >/etc/fstab
# What the kernel got, and /boot as on a firewall.
cp /proc/cmdline /tmp/cmdline
at_start() { { cat /tmp/cmdline | tr '\n' ' '; echo "$1"; } >/tmp/now; mount --bind /tmp/now /proc/cmdline; }
mount --bind /boot /boot && mount -o remount,bind,ro /boot
/usr/lib/kvguard/kvguard-update entry
grep -q nomodeset /boot/ngfw.cfg
systemctl daemon-reload

# Linux loads it at the start here, where nothing of ours was there yet.
modprobe -r amdgpu ttm
at_start nomodeset
# Without its firmware the screen would become black.
if systemctl start kvguard-graphics; then exit 1; fi
grep -q nomodeset /boot/ngfw.cfg
mkdir -p /usr/lib/firmware/amdgpu
systemctl start kvguard-graphics
without nomodeset /boot/ngfw.cfg
grep -q console=ttyS0 /boot/ngfw.cfg
journalctl -u kvguard-graphics | grep "Restart the firewall once"
without '^amdgpu' /proc/modules
# After the restart.
umount /proc/cmdline
systemctl restart kvguard-graphics
without nomodeset /boot/ngfw.cfg
lsmod | grep '^amdgpu'
pages=$(cat /sys/module/ttm/parameters/pages_limit)
total=$(awk '/^MemTotal:/ { print int($2 / 4) }' /proc/meminfo)
echo "graphics may have $pages of $total pages"
((pages > 0 && pages * 4 <= total))
# No container has the GPU any more.
systemctl stop kvguard-graphics
grep -q nomodeset /boot/ngfw.cfg
findmnt -no OPTIONS /boot | grep -w ro
echo "Graphics drivers work"
