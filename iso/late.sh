#!/bin/sh
# The installer runs this at the end, with the new system in /target.
set -ex
# When something fails, the end of the log says why on the screen.
log=/target/var/log/kvguard-install.log
finish() {
	code=$?
	[ $code = 0 ] || tail -n 40 $log >/dev/console
	exit $code
}
trap finish EXIT
exec >$log 2>&1
mkdir -p /target/opt/kvguard-packages
cp /cdrom/kvguard/packages/* /target/opt/kvguard-packages/
# Only our packages, not the installation medium that apt would ask for.
: >/target/etc/apt/sources.list
cat >/target/etc/apt/sources.list.d/kvguard-install.list <<LIST
deb [trusted=yes] file:/opt/kvguard-packages ./
LIST
in-target apt-get update
in-target apt-get install -y --no-install-recommends kvguard kvguard-platform kvguard-ips kvguard-antivirus kvguard-dns-filter kvguard-ai-gateway kvguard-backup openssh-server
# What a GPU needs before containers can use it.
if [ "$(uname -m)" = x86_64 ]; then in-target apt-get install -y --no-install-recommends firmware-amd-graphics firmware-intel-graphics; fi
rm -rf /target/opt/kvguard-packages /target/etc/apt/sources.list.d/kvguard-install.list
cat >/target/etc/apt/sources.list <<LIST
deb http://deb.debian.org/debian trixie main non-free-firmware
deb http://deb.debian.org/debian trixie-updates main non-free-firmware
deb http://security.debian.org/debian-security trixie-security main non-free-firmware
LIST
in-target /usr/lib/kvguard/take-over --yes
in-target /usr/lib/kvguard/harden
# The boot loader gets an entry in the firmware.
efi=/sys/firmware/efi/efivars
if [ -d $efi ] && [ -z "$(ls /target$efi 2>/dev/null)" ]; then mount -t efivarfs efivarfs /target$efi || true; fi
# Systems A and B, and a boot menu that undoes an update that does not work.
in-target /usr/lib/kvguard/kvguard-update setup
# With several drives, everything can be on two of them from the start. The
# firewall works without, so this is no reason to stop.
sh /cdrom/kvguard/mirror.sh || echo "The drives are not mirrored. Do it later on the page Drives." >/dev/console
