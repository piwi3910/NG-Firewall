#!/bin/bash
# Publishes updates so that firewalls find them. For GitHub Actions:
#   iso/publish.sh nightly|TAG VERSION COMMIT DIR
# DIR has kuvryn-guard-VERSION-ARCH.update and the packages of the modules. The release "channels" has the list of
# versions and the nightly builds. Those of a tag are in the release of the tag,
# which must exist.
# Needs: dpkg gh jq python3
set -euo pipefail
tag=$1 version=$2 commit=$3 dir=$4
cd "$(dirname "$0")/.."
base=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/releases/download
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release view channels --repo "$GITHUB_REPOSITORY" >/dev/null 2>&1 ||
	gh release create channels --repo "$GITHUB_REPOSITORY" --prerelease --latest=false --target "$commit" --title "Update channels" \
		--notes "The list of versions that firewalls look at, and the nightly builds. Releases to install are next to this one."
assets() { gh api "repos/$GITHUB_REPOSITORY/releases/tags/channels" --jq '.assets[].name'; }
if grep -qx versions.json <<<"$(assets)"; then
	gh release download channels --repo "$GITHUB_REPOSITORY" --pattern versions.json --dir "$work"
fi
files=()
# What modules a version has, to know later whether there is something newer.
export CONTENTS=$work/contents
mkdir "$CONTENTS"
for arch in amd64 arm64; do
	iso/contents.sh "$dir" "$arch" >"$CONTENTS/$arch.json"
	f=$work/kuvryn-guard-$arch.update
	# A name of its own for each build, so nobody gets another one halfway.
	[ "$tag" = nightly ] && f=$work/nightly-${version##*build}-$arch.update
	ln "$dir/kuvryn-guard-$version-$arch.update" "$f" 2>/dev/null || cp "$dir/kuvryn-guard-$version-$arch.update" "$f"
	files+=("$f")
done
if [ "$tag" = nightly ]; then
	gh release upload channels --repo "$GITHUB_REPOSITORY" --clobber "${files[@]}"
	iso/versions.sh "$work/versions.json" "$base/channels" "$commit" "${files[@]}"
else
	# The commit is that of the last nightly build.
	last=
	if [ -f "$work/versions.json" ]; then last=$(jq -r '.commit // ""' "$work/versions.json"); fi
	iso/versions.sh "$work/versions.json" "$base/$tag" "$last" "${files[@]}"
fi
gh release upload channels --repo "$GITHUB_REPOSITORY" --clobber "$work/versions.json"
assets | while read -r a; do
	[[ $a == nightly-* ]] || continue
	jq -e --arg a "/$a" 'any(.versions[]; .url | endswith($a))' "$work/versions.json" >/dev/null ||
		gh release delete-asset channels "$a" --repo "$GITHUB_REPOSITORY" --yes
done
