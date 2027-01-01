#!/bin/sh
# The installer runs this before it asks for the disk. It leaves a step that
# runs once the base system is there: with BIOS, the boot loader goes to the
# disk that holds it. The installer's own choice is the first disk, which can be
# the USB stick.
set -e
step=/usr/lib/post-base-installer.d/50kvguard-boot-disk
mkdir -p "${step%/*}"
cat >$step <<'STEP'
#!/bin/sh
root=$(sed -n 's|^\(/dev/[^ ]*\) /target .*|\1|p' /proc/mounts | tail -n 1)
disk=$(basename "$(dirname "$(readlink -f "/sys/class/block/${root##*/}")")")
if [ -b "/dev/$disk" ]; then
	logger -t kvguard "boot loader goes to /dev/$disk"
	debconf-set grub-installer/bootdev "/dev/$disk"
fi
exit 0
STEP
chmod 755 $step
