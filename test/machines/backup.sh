#!/bin/bash
# Adds what TestRealBackup needs to what prepare.sh made: Velero, a directory on Btrfs for
# the data, and a server with a shared folder. For a machine that is thrown away afterwards.
set -euo pipefail
cd "$(dirname "$0")/../.."
apt-get update -q >/dev/null && apt-get install -y -q samba btrfs-progs >/dev/null
docker build --target backup -t ngfw.local/backup:test packaging/modules
docker save ngfw.local/backup:test -o /usr/share/kvguard/modules/backup.tar
echo '{ "image": "ngfw.local/backup:test", "version": "test", "archive": "backup.tar" }' >/usr/share/kvguard/modules/backup.json

disk=$(mktemp -d)
truncate -s 30G "$disk.img"
mkfs.btrfs -q "$disk.img"
mount -o loop "$disk.img" "$disk"
btrfs subvolume create "$disk/@volumes" >/dev/null
mkdir -p /var/lib/kvguard-volumes
mount -o "subvol=@volumes,nosuid,nodev" "$(findmnt -no SOURCE "$disk")" /var/lib/kvguard-volumes

systemctl stop smbd nmbd 2>/dev/null || true
useradd -M nas
printf 'only for this test\nonly for this test\n' | smbpasswd -s -a nas
install -d -o nas /srv/nas
cat >/etc/samba/smb.conf <<'CONF'
[global]
interfaces = 127.0.0.1
bind interfaces only = yes
[b]
path = /srv/nas
read only = no
CONF
systemctl start smbd
