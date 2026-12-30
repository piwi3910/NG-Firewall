#!/bin/sh
# Takes over the latest domains of apps from domain-list-community.
set -e
cd "$(dirname "$0")/../.."
module=github.com/v2fly/domain-list-community
version=$(go list -m -f '{{.Version}}' "$module@latest")
dir=$(go env GOMODCACHE)/$module@$version
(cd /tmp && go mod download "$module@$version")
go run ./internal/apps/generate "$dir/data" internal/apps/domains.txt
