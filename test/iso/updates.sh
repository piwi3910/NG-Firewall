#!/bin/bash
# Makes updates for the installation test: one whose control service does not
# start and a good one, both without a restart, and three with a restart: the same
# broken one, one that hangs early, and a good one. Runs after iso/build-update.sh:
#   test/iso/updates.sh VERSION
# They are signed with a key made here, never with that of real updates. The test
# makes its firewall trust build/test.pub.
set -euo pipefail
version=$1
arch=$(dpkg --print-architecture)
cd "$(dirname "$0")/../.."
all=build/update-$arch/packages
make() { # name; changes the package in $root first
	local name=$1 packages=$2 install=$3 notes=${4:-}
	sed -i "s/^Version: .*/Version: $version+$name/" "$root/DEBIAN/control"
	rm -f "$packages"/ngfw_*.deb
	dpkg-deb --root-owner-group -Zgzip -z1 --build "$root" "$packages/ngfw_$version+${name}_$arch.deb" >/dev/null
	(cd "$packages" && apt-ftparchive packages . >Packages)
	build/ngfw-update pack -key "$key" -version "$version+$name" -arch "$arch" -notes "$notes" -install "$install" "$packages" "build/test-$name.update"
}
root=$(mktemp -d) few=$(mktemp -d) module=
key=$(mktemp -u)
notes=$(mktemp)
echo "Restart: for the test" >"$notes"
trap 'rm -rf "$root" "$few" "$key" "$module" "$notes"' EXIT
build/ngfw-update key "$key"
build/ngfw-update public "$key" >build/test.pub
dpkg-deb -R "$all/ngfw_${version}_$arch.deb" "$root"

mv "$root/usr/sbin/ngfwd" "$root/usr/sbin/ngfwd.real"
cat >"$root/usr/sbin/ngfwd" <<'BROKEN'
#!/bin/sh
case "$*" in *-check* | *-rules-only*) exec "$0.real" "$@" ;; esac
echo "broken for the test" >&2
exit 1
BROKEN
chmod 755 "$root/usr/sbin/ngfwd"
make a.broken "$few" ngfw
make b.broken "$few" ngfw "$notes"
mv "$root/usr/sbin/ngfwd.real" "$root/usr/sbin/ngfwd"
make b.live "$few" ngfw

# A module alone, for the version that runs then. It says that it is another one.
module=$(mktemp -d)
dpkg-deb -R "$all/ngfw-ips_${version}_$arch.deb" "$module/tree"
sed -i 's/"version": "\([^"]*\)"/"version": "\1-test"/' "$module/tree/usr/share/ngfw/modules/ips.json"
sed -i "s/^Version: .*/Version: $version+b.live+m.ips/" "$module/tree/DEBIAN/control"
mkdir "$module/packages"
dpkg-deb --root-owner-group -Zgzip -z1 --build "$module/tree" "$module/packages/ngfw-ips_$version+b.live+m.ips_$arch.deb" >/dev/null
(cd "$module/packages" && apt-ftparchive packages . >Packages)
build/ngfw-update pack -key "$key" -version "$version+b.live+m.ips" -arch "$arch" -module ips -for "$version+b.live" -program test -install ngfw-ips "$module/packages" build/test-m.ips.update

hang=$root/usr/share/initramfs-tools/scripts/init-premount/hang
mkdir -p "$(dirname "$hang")"
# shellcheck disable=SC2016 # expands later
printf '#!/bin/sh\n[ "$1" = prereqs ] && exit 0\necho "hanging for the test"\nwhile :; do sleep 1; done\n' >"$hang"
chmod 755 "$hang"
make c.hanging "$few" ngfw
rm "$hang"

make d.good "$all" "ngfw,ngfw-platform,ngfw-ips,linux-image-$arch" "$notes"
