#!/bin/bash
# Adds updates to the list that firewalls look at, and keeps the newest three
# builds that are not releases:
#   iso/versions.sh LIST ADDRESS COMMIT FILE...
# ADDRESS is where the files will be, below which they keep their names. What the
# list says comes from the signed start of each file, and firewalls check it there.
# CONTENTS can be a directory with ARCH.json from iso/contents.sh.
# Needs: jq
set -euo pipefail
list=$1 address=$2 commit=$3
shift 3
[ -s "$list" ] || echo '{"versions":[]}' >"$list"
for f; do
	tar -xOf "$f" manifest.json | jq --arg url "$address/$(basename "$f")" \
		--argjson contents "$(arch=$(tar -xOf "$f" manifest.json | jq -r .architecture); cat "${CONTENTS:-/none}/$arch.json" 2>/dev/null || echo '{}')" \
		'{version, architecture, contents: $contents, built, security: ((.notes // "") | test("(^|\n)\\s*security:"; "i")), url: $url}'
done | jq -s --slurpfile old "$list" --arg commit "$commit" '
	def release: .version | test("^[0-9]+\\.[0-9]+\\.[0-9]+$");
	. as $new
	| ($old[0].versions | map(select(. as $o | $new | all(.version != $o.version or .architecture != $o.architecture)))) + $new
	| (map(select(release | not)) | group_by(.architecture) | map(sort_by(.built) | reverse | .[:3]) | add // []) as $builds
	| {commit: $commit, modules: ($old[0].modules // []), versions: (map(select(release)) + $builds | sort_by(.built))}' >"$list.new"
mv "$list.new" "$list"
