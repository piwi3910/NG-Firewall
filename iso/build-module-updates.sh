#!/bin/bash
# Makes an update of each module that is newer than what firewalls can get, for
# firewalls that run a release. Runs after packaging/build-modules.sh:
#   iso/build-module-updates.sh RELEASE VERSION ARCH LIST
# LIST is versions.json, which knows what is published. The results are
# build/module-NAME-VERSION-ARCH.update.
# Needs: apt-utils dpkg jq python3, build/kvguard-update and the key build/update.key
set -euo pipefail
release=$1 version=$2 arch=$3 list=$4
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
now=$(iso/contents.sh build "$arch")
for name in $(jq -r 'keys[]' <<<"$now"); do
	content=$(jq -r --arg n "$name" '.[$n]' <<<"$now")
	published=$(jq -r --arg n "$name" --arg r "$release" --arg a "$arch" '
		([.modules[]? | select(.module == $n and .for == $r and .architecture == $a)] | max_by(.built) | .content) //
		([.versions[] | select(.version == $r and .architecture == $a)][0].contents[$n]) // ""' "$list")
	if [ -z "$published" ]; then
		echo "$name: release $release does not have it"
		continue
	elif [ "$published" = "$content" ]; then
		echo "$name: nothing new"
		continue
	fi
	dir=$work/$name deb=build/kvguard-${name}_${version}_$arch.deb
	mkdir "$dir"
	cp "$deb" "$dir/"
	(cd "$dir" && apt-ftparchive packages . >Packages)
	program=$(dpkg-deb --fsys-tarfile "$deb" | tar -xO "./usr/share/kvguard/modules/$name.json" | jq -r .version)
	printf 'Built with the newest parts of Debian and of its own program.\n' >"$work/notes"
	build/kvguard-update pack -key build/update.key -version "$version" -arch "$arch" -notes "$work/notes" -module "$name" -for "$release" \
		-program "$program" -install "kvguard-$name" "$dir" "build/module-$name-$version-$arch.update"
	echo "$content" >"build/module-$name-$version-$arch.content"
	echo "$name: $program"
done
