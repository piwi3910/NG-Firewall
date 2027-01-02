#!/bin/bash
# Says what is in the packages of modules, as JSON such as {"ips":"0123456789ab"}.
# It is the same for two builds of the same thing:
#   iso/contents.sh DIR ARCH
# Needs: dpkg jq python3
set -euo pipefail
dir=$1 arch=$2
here=$(dirname "$0")
for f in "$dir"/kvguard-*_"$arch".deb; do
	name=$(dpkg-deb -f "$f" Package)
	# Images are saved with times. The description next to each names its content.
	# The list of changes depends on whether GitHub answered.
	sum=$(dpkg-deb --fsys-tarfile "$f" | python3 "$here/../packaging/modules/content.py" '\.tar$' '\.changes$' '^usr/share/doc/' | sha256sum | cut -c1-12)
	jq -n --arg name "${name#kvguard-}" --arg sum "$sum" '{($name): $sum}'
done | jq -cs 'add // {}'
