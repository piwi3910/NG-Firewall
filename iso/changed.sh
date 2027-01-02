#!/bin/bash
# Says what a change needs besides the usual tests, as lines for GITHUB_OUTPUT:
#   iso/changed.sh FROM [TO]
# install: how the firewall is packaged, installed or updated, so test that.
# installer: only a new ISO brings this to new installations.
# boards: the disk images for small ARM boards.
set -euo pipefail
files=$(git diff --name-only "$1" "${2:-HEAD}")
has() { if grep -qE "$1" <<<"$files"; then echo true; else echo false; fi; }
echo "install=$(has '^(iso|packaging|test/iso|cmd/kvguard-update|internal/update)/|^\.github/workflows/build\.yml$')"
echo "installer=$(has '^iso/[^/]*\.(cfg|templates)$|^iso/(build|early|late|mirror)\.sh$|^packaging/files/harden$|^internal/update/(setup|disk|mirror)[^/]*\.go$')"
echo "boards=$(has '^(iso/board|cmd/kvguard-update|internal/update)/|^test/iso/board\.py$')"
