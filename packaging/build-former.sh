#!/bin/bash
# Builds the packages with the names of before, when everything was called ngfw:
#   packaging/build-former.sh VERSION ARCH DIR
# A firewall from that time asks for a package ngfw in an update, and calls two
# programs in it. The packages of the modules keep dpkg from purging what the
# former ones had. All of them are almost empty and bring the ones of now.
# Not in the section oldlibs: apt then takes them away again in the same update.
set -euo pipefail
version=$1 arch=$2 dir=$3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for name in "" -platform -ips -antivirus -dns-filter -ai-gateway -backup; do
	root=$work/ngfw$name
	mkdir -p "$root/DEBIAN"
	chmod 755 "$root"
	if [ -z "$name" ]; then
		mkdir -p "$root/usr/sbin" "$root/usr/lib/ngfw"
		# It tries this one before the package of now is there. Then the one in the
		# new system answers, before anything starts.
		cat >"$root/usr/sbin/ngfwd" <<-'PROGRAM'
			#!/bin/sh
			[ -x /usr/sbin/kvguardd ] || exit 0
			exec /usr/sbin/kvguardd "$@"
		PROGRAM
		printf '#!/bin/sh\nexec /usr/lib/kvguard/kvguard-update "$@"\n' >"$root/usr/lib/ngfw/ngfw-update"
		chmod 755 "$root/usr/sbin/ngfwd" "$root/usr/lib/ngfw/ngfw-update"
	fi
	cat >"$root/DEBIAN/control" <<-CONTROL
		Package: ngfw$name
		Version: $version
		Architecture: $arch
		Maintainer: Kuvryn Guard <noreply@github.com>
		Section: net
		Priority: optional
		Depends: kvguard$name
		Description: former name of kvguard$name
		 Brings firewalls from before the product had its name to the package of now.
	CONTROL
	dpkg-deb --root-owner-group -Zxz --build "$root" "$dir/ngfw${name}_${version}_$arch.deb" >/dev/null
done
