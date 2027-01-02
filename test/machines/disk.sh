#!/bin/bash
# Gives this computer a data partition like that of an installed firewall, small enough to
# fill. For a machine that is thrown away afterwards, after prepare.sh.
set -euo pipefail
command -v mkfs.btrfs >/dev/null || { apt-get update -q; apt-get install -y -q btrfs-progs; }
file=/var/data.img
truncate -s "${SIZE:-16G}" "$file"
mkfs.btrfs -q "$file"
disk=$(losetup -f --show "$file")
top=$(mktemp -d)
mount "$disk" "$top"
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
