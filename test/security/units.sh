#!/bin/bash
# Every service that runs all the time is confined. A new one that is not, or a
# misspelled setting, fails here.
#   test/security/units.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
# These start or change the system itself, so they keep the rights of root.
all=" kvguard-boot kvguard-rules kvguard-trial kvguard-platform kvguard-containers kvguard-cloudflared-net kvguard-pangolin-net kvguard-ngrok-net kvguard-pppoe@ kvguard-storage kvguardd "
bad=0
for f in packaging/units/*.service packaging/modules/platform/*.service; do
	name=$(basename "$f" .service)
	if wrong=$(systemd-analyze verify --man=no "$f" 2>&1 | grep -E "^[^ ]*$name\.service:[0-9]+: " | grep -E 'Unknown|Failed to parse|Invalid|ignoring'); then
		echo "$wrong"
		bad=1
	fi
	[[ "$all" != *" $name "* ]] || continue
	# From 0, nothing allowed, to 100, everything.
	if ! systemd-analyze security --offline=true --no-pager --threshold=56 "$f" >/dev/null 2>&1; then
		echo "$f may do too much. See: systemd-analyze security --offline=true $f"
		bad=1
	fi
done
exit $bad
