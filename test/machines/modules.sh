#!/bin/bash
# Gets drivers that the kernel of this machine has in another package, if it has them there.
#   test/machines/modules.sh <module>...
set -euo pipefail
missing() { for m; do modinfo "$m" >/dev/null 2>&1 || echo "$m"; done; }
if [ -n "$(missing "$@")" ]; then
	apt-get update -q >/dev/null
	apt-get install -qy "linux-modules-extra-$(uname -r)" >/dev/null || true
fi
left=$(missing "$@")
[ -z "$left" ] || { echo "Linux $(uname -r) has no $left"; exit 1; }
