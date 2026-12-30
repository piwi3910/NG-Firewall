#!/bin/sh
# Builds the Debian package. Usage: packaging/build-deb.sh amd64|arm64 VERSION
# The web interface must be built already (make web).
set -eu
arch=$1 version=$2
cd "$(dirname "$0")/.."
[ -f web/dist/index.html ] || { echo "run make web first" >&2; exit 1; }
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
for cmd in ngfwd ngfw ngfw-bastion; do
	case $cmd in
	ngfwd) dir=usr/sbin ;;
	ngfw) dir=usr/bin ;;
	*) dir=usr/lib/ngfw ;;
	esac
	mkdir -p "$root/$dir"
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=$version" -o "$root/$dir/$cmd" "./cmd/$cmd"
done
install -d "$root/usr/share/ngfw" "$root/etc/ngfw" "$root/etc/ppp/peers"
cp -r web/dist "$root/usr/share/ngfw/web"
install -Dm644 -t "$root/usr/lib/systemd/system" packaging/units/*
install -Dm644 packaging/files/chrony-dropin.conf "$root/usr/lib/systemd/system/chrony.service.d/ngfw.conf"
install -Dm644 packaging/files/chrony.env "$root/usr/lib/ngfw/chrony.env"
install -Dm755 packaging/files/take-over "$root/usr/lib/ngfw/take-over"
install -Dm644 packaging/files/sysctl.conf "$root/usr/lib/sysctl.d/60-ngfw.conf"
install -Dm644 packaging/files/modules.conf "$root/usr/lib/modules-load.d/ngfw.conf"
install -Dm644 packaging/files/sysusers.conf "$root/usr/lib/sysusers.d/ngfw.conf"
install -Dm644 api/openapi.yaml "$root/usr/share/doc/ngfw/openapi.yaml"
install -Dm644 LICENSE "$root/usr/share/doc/ngfw/copyright"
ln -s /var/lib/ngfw/ngfw.conf "$root/etc/ngfw/ngfw.conf"
mkdir "$root/DEBIAN"
cat >"$root/DEBIAN/control" <<CONTROL
Package: ngfw
Version: $version
Architecture: $arch
Maintainer: NG Firewall <noreply@github.com>
Section: net
Priority: optional
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: nftables, iputils-ping, dnsmasq-base, haproxy, chrony, ppp, conntrack, iproute2, udev, systemd (>= 257), dbus, ca-certificates
Recommends: openssh-server
Homepage: https://github.com/piwi3910/NG-Firewall
Description: next generation firewall with one API, web interface and command line
 Runs a Debian machine as a firewall: zones, policies, shared address objects,
 NAT, VLANs, bridges, PPPoE, DHCP, DNS, time, reverse proxy and certificates.
 .
 Installing the package changes nothing on the network of the machine until
 /usr/lib/ngfw/take-over is run.
CONTROL
cat >"$root/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
	systemd-sysusers ngfw.conf
fi
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	# Ours runs as ngfw-proxy, only when something is published.
	if systemctl is-enabled --quiet ngfwd.service; then
		systemctl disable --now haproxy.service || true
	fi
	if [ -n "$2" ] && systemctl is-enabled --quiet ngfwd.service; then
		systemctl restart ngfwd.service
	fi
fi
POSTINST
cat >"$root/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
	for unit in ngfwd ngfw-rules; do
		rm -f "/etc/systemd/system/multi-user.target.wants/$unit.service" "/etc/systemd/system/sysinit.target.wants/$unit.service"
	done
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
POSTRM
chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/postrm"
mkdir -p build
dpkg-deb --root-owner-group -Zxz --build "$root" "build/ngfw_${version}_$arch.deb"
