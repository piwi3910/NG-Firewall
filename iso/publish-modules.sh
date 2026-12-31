#!/bin/bash
# Publishes updates of modules next to the list of versions. For GitHub Actions:
#   iso/publish-modules.sh DIR
# DIR has the files of iso/build-module-updates.sh. Only the newest update of each
# module stays, because each has all of the module.
# Needs: gh jq
set -euo pipefail
dir=$1
base=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/releases/download/channels
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download channels --repo "$GITHUB_REPOSITORY" --pattern versions.json --dir "$work"
list=$work/versions.json
for f in "$dir"/module-*.update; do
	# GitHub changes some characters in names, such as +.
	name=$(basename "$f" | tr '+~' '--')
	cp "$f" "$work/$name"
	tar -xOf "$f" manifest.json | jq --arg url "$base/$name" --arg content "$(cat "${f%.update}.content")" \
		'{module, version, for, architecture, built, security: ((.notes // "") | test("(^|\n)\\s*security:"; "i")), url: $url, content: $content}'
	gh release upload channels --repo "$GITHUB_REPOSITORY" --clobber "$work/$name" >&2
done | jq -s --slurpfile old "$list" '
	. as $new | $old[0]
	| .modules = ([(.modules // [])[] | select(. as $o | $new | all(.module != $o.module or .architecture != $o.architecture))] + $new)' >"$list.new"
mv "$list.new" "$list"
gh release upload channels --repo "$GITHUB_REPOSITORY" --clobber "$list"
gh api "repos/$GITHUB_REPOSITORY/releases/tags/channels" --jq '.assets[].name' | while read -r a; do
	[[ $a == module-* ]] || continue
	jq -e --arg a "/$a" 'any(.modules[]; .url | endswith($a))' "$list" >/dev/null ||
		gh release delete-asset channels "$a" --repo "$GITHUB_REPOSITORY" --yes
done
