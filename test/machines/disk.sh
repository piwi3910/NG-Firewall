#!/bin/bash
# Gives this computer a data partition like that of an installed firewall, small enough to
# fill. For a machine that is thrown away afterwards, after prepare.sh.
set -euo pipefail
command -v mkfs.btrfs >/dev/null || { apt-get update -q; apt-get install -y -q btrfs-progs; }
file=/var/data.img
fallocate -l "${SIZE:-16G}" "$file" # all of it now, so that only what is next to it counts
mkfs.btrfs -q -K "$file"
disk=$(losetup -f --show "$file")
top=$(mktemp -d)
# The first mount decides for all. Otherwise deleting makes holes in the file, and filling
# them again looks like an app that writes next to this disk.
mount -o nodiscard "$disk" "$top"
while read -r volume dir options; do
	btrfs -q subvolume create "$top/$volume"
	mkdir -p "$dir"
	mount -o "subvol=$volume,$options" "$disk" "$dir"
done <<'LIST'
@volumes /var/lib/kvguard-volumes nosuid,nodev
@platform-a /var/lib/kvguard-platform nodev
@log /var/log/kvguard-test nosuid,nodev,noexec
LIST
umount "$top"
findmnt -t btrfs
