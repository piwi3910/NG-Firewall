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
for cmd in ngfwd kvguard ngfw-bastion ngfw-portal ngfw-apps ngfw-update ngfw-login ngfw-watchdog; do
	case $cmd in
	ngfwd) dir=usr/sbin ;;
	kvguard) dir=usr/bin ;;
	*) dir=usr/lib/ngfw ;;
	esac
	mkdir -p "$root/$dir"
	# Only these say their version. The others stay the same file while their code
	# does, so an update does not have to start them again.
	flags="-s -w"
	case $cmd in ngfwd | kvguard) flags="$flags -X main.version=$version" ;; esac
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "$flags" -o "$root/$dir/$cmd" "./cmd/$cmd"
done
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-decrypt" ./cmd/ngfw-decrypt
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-accelerate" ./cmd/ngfw-accelerate
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-forward" ./cmd/ngfw-forward
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-webfirewall" ./cmd/ngfw-webfirewall
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-ai-gateway" ./cmd/ngfw-ai-gateway
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-wifi" ./cmd/ngfw-wifi
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-ptp" ./cmd/ngfw-ptp
install -Dm644 "$(go list -m -f '{{.Dir}}' github.com/corazawaf/coraza/v3)/LICENSE" "$root/usr/share/doc/ngfw/coraza.txt"
install -Dm644 "$(go list -m -f '{{.Dir}}' github.com/corazawaf/coraza-coreruleset/crs/v4)/LICENSE" "$root/usr/share/doc/ngfw/owasp-crs.txt"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go -C dnsproof build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/usr/lib/ngfw/ngfw-dnsproof" .
install -Dm644 "$(go -C dnsproof list -m -f '{{.Dir}}' github.com/go-acme/lego/v5)/LICENSE" "$root/usr/share/doc/ngfw/lego.txt"
# What a firewall has no use for stays out.
omit=
for t in ace appconnectors aws bird capture cli clientupdate cloud completion debugportmapper doctor drive kube \
	linuxdnsfight networkmanager outboundproxy peerapiclient posture relayserver resolved serve ssh synology syspolicy \
	systray taildrop tap tpm wakeonlan webbrowser webclient; do omit=$omit,ts_omit_$t; done
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go -C tailscale build -trimpath -buildvcs=false -tags "${omit#,}" \
	-ldflags "-s -w" -o "$root/usr/lib/ngfw/tailscaled" tailscale.com/cmd/tailscaled
install -Dm644 "$(go -C tailscale list -m -f '{{.Dir}}' tailscale.com)/LICENSE" "$root/usr/share/doc/ngfw/tailscale.txt"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go -C cloudflared build -trimpath -buildvcs=false \
	-ldflags "-s -w -X main.Version=ngfw" -o "$root/usr/lib/ngfw/cloudflared" github.com/cloudflare/cloudflared/cmd/cloudflared
install -Dm644 "$(go -C cloudflared list -m -f '{{.Dir}}' github.com/cloudflare/cloudflared)/LICENSE" "$root/usr/share/doc/ngfw/cloudflared.txt"
# Not built with Go, so another architecture needs a compiler for it.
[ "$arch" = "$(dpkg --print-architecture)" ] || : "${CC:?set CC to a C compiler for $arch that finds OpenSSL}"
plugin=usr/lib/ipsec/plugins/libstrongswan-ngfw-mlkem.so
packaging/build-mlkem.sh "$root/$plugin"
chmod 644 "$root/$plugin"
install -Dm644 packaging/files/strongswan-mlkem.conf "$root/etc/strongswan.d/charon/ngfw-mlkem.conf"
install -Dm644 packaging/mlkem/mlkem.c "$root/usr/share/doc/ngfw/mlkem.c" # its license and source
install -d "$root/usr/share/ngfw" "$root/etc/ngfw" "$root/etc/ppp/peers"
cp -r web/dist "$root/usr/share/ngfw/web"
cp -r web/dist-portal "$root/usr/share/ngfw/portal"
install -Dm644 CHANGELOG.md "$root/usr/share/ngfw/CHANGELOG.md" # shown after an update
install -Dm644 -t "$root/usr/lib/systemd/system" packaging/units/*
install -Dm644 packaging/files/chrony-dropin.conf "$root/usr/lib/systemd/system/chrony.service.d/ngfw.conf"
install -Dm644 packaging/files/chrony.env "$root/usr/lib/ngfw/chrony.env"
install -Dm755 packaging/files/take-over "$root/usr/lib/ngfw/take-over"
install -Dm755 packaging/files/harden "$root/usr/lib/ngfw/harden"
ln -s kvguard "$root/usr/bin/ngfw" # its name before the product had one
ln -s /usr/bin/kvguard "$root/usr/lib/ngfw/ngfw-shell"
install -Dm644 packaging/files/pam-ssh "$root/etc/pam.d/ngfw-ssh"
install -Dm644 packaging/files/sshd.conf "$root/usr/lib/ngfw/sshd.conf"
install -Dm644 packaging/files/ssh-root.txt "$root/usr/lib/ngfw/ssh-root.txt"
install -Dm755 packaging/files/drive-health "$root/usr/lib/ngfw/drive-health"
install -Dm755 packaging/files/sensors "$root/usr/lib/ngfw/sensors"
install -Dm755 packaging/files/ups-cut "$root/usr/lib/systemd/system-shutdown/ngfw-ups"
install -Dm755 packaging/files/update-grub "$root/usr/lib/ngfw/update-grub"
install -Dm755 packaging/files/initramfs-hook "$root/usr/share/initramfs-tools/hooks/ngfw"
install -Dm755 packaging/files/initramfs-trial "$root/usr/share/initramfs-tools/scripts/init-top/ngfw"
# Firewalls accept updates that are signed with this key.
if [ -f build/update.key ]; then
	install -d "$root/usr/share/ngfw/update-keys"
	go run ./cmd/ngfw-update public build/update.key >"$root/usr/share/ngfw/update-keys/release.pub"
	chmod 644 "$root/usr/share/ngfw/update-keys/release.pub"
fi
install -Dm755 packaging/files/ppp-ipv6-up "$root/etc/ppp/ipv6-up.d/ngfw"
install -Dm755 packaging/files/cloudflared-net "$root/usr/lib/ngfw/cloudflared-net"
install -Dm644 packaging/files/sysctl.conf "$root/usr/lib/sysctl.d/60-ngfw.conf"
install -Dm644 packaging/files/sysctl-hardening.conf "$root/usr/lib/sysctl.d/61-ngfw-hardening.conf"
install -Dm644 packaging/files/modprobe.conf "$root/usr/lib/modprobe.d/ngfw.conf"
install -Dm644 packaging/files/networkd.conf "$root/usr/lib/systemd/networkd.conf.d/60-ngfw.conf"
install -Dm644 packaging/files/modules.conf "$root/usr/lib/modules-load.d/ngfw.conf"
install -Dm644 packaging/files/networkd.conf "$root/usr/lib/systemd/networkd.conf.d/ngfw.conf"
install -Dm644 packaging/files/sysusers.conf "$root/usr/lib/sysusers.d/ngfw.conf"
install -Dm644 api/openapi.yaml "$root/usr/share/doc/ngfw/openapi.yaml"
install -Dm644 LICENSE "$root/usr/share/doc/ngfw/copyright"
install -Dm644 internal/apps/LICENSE.domains "$root/usr/share/doc/ngfw/domain-list-community.txt"
install -Dm644 packaging/files/strongswan.conf "$root/etc/strongswan.d/ngfw.conf"
ln -s /var/lib/ngfw/ngfw.conf "$root/etc/ngfw/ngfw.conf"
mkdir "$root/DEBIAN"
# What Secure Boot needs. Small ARM boards do not have it.
signed=
[ "$arch" = amd64 ] && signed=" shim-signed, grub-efi-amd64-signed, efibootmgr,"
cat >"$root/DEBIAN/control" <<CONTROL
Package: ngfw
Version: $version
Architecture: $arch
Maintainer: Kuvryn Guard <noreply@github.com>
Section: net
Priority: optional
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: nftables, iputils-ping, dnsmasq-base, haproxy, snmpd, chrony, linuxptp, ppp, conntrack, conntrackd, tcpdump, unbound, tayga, igmpproxy, iproute2, udev, wireguard-tools, openvpn, charon-systemd, strongswan-swanctl, libstrongswan-standard-plugins, libcharon-extauth-plugins, libcharon-extra-plugins, libstrongswan (>= 6.0.1), libstrongswan (<< 6.0.2~), libssl3t64 (>= 3.5), frr (>= 10), frr-pythontools, systemd (>= 257), btrfs-progs, e2fsprogs, mdadm, dosfstools, fdisk, apparmor, libnss-systemd, libpam-modules, dbus, nut-server, nut-snmp, smartmontools, kmod, freeradius, modemmanager, hostapd, wpasupplicant, wireless-regdb, polkitd, usb-modeswitch, ieee-data, console-setup, kbd,$signed ca-certificates
Recommends: openssh-server
Homepage: https://github.com/piwi3910/NG-Firewall
Description: next generation firewall with one API, web interface and command line
 Runs a Debian machine as a firewall: zones, policies, shared address objects,
 NAT, VPN, VLANs, bridges, tunnels, PPPoE, Wi-Fi, mobile connections, routing protocols, DHCP, DNS, time,
 reverse proxy and certificates.
 .
 Installing the package changes nothing on the network of the machine until
 /usr/lib/ngfw/take-over is run.
CONTROL
cat >"$root/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
	systemd-sysusers ngfw.conf
	# Older versions wrote it without the address for the firewall's own servers.
	if [ "$(cat /etc/resolv.conf 2>/dev/null)" = "nameserver 127.0.0.1" ]; then
		printf 'nameserver 127.0.0.2\nnameserver 127.0.0.1\n' >/etc/resolv.conf
	fi
fi
# This version may keep something on the data partition that earlier ones did not have.
if [ "$1" = configure ] && [ -d /run/systemd/system ]; then
	# As a unit, because an update sees mounts of its own, which end with it.
	systemd-run --quiet --wait --collect --unit=ngfw-volumes /usr/lib/ngfw/ngfw-update volumes || true
fi
# A live update starts what changed again itself, once everything is there.
if [ "$1" = configure ] && [ -d /run/systemd/system ] && [ -z "$NGFW_LIVE" ]; then
	systemctl daemon-reload
	# Ours run under names of their own, only when something uses them.
	if systemctl is-enabled --quiet ngfwd.service; then
		for unit in haproxy.service snmpd.service unbound.service tayga.service igmpproxy.service conntrackd.service freeradius.service openvpn.service nut-server.service nut-driver-enumerator.path nut-driver-enumerator.service nut.target smartmontools.service hostapd.service wpa_supplicant.service timemaster.service; do
			systemctl disable --now "$unit" || true
		done
		# ngfwd starts this one again when it has a modem to look after.
		systemctl disable ModemManager.service || true
	fi
	if [ -n "$2" ] && systemctl is-enabled --quiet ngfwd.service; then
		systemctl restart ngfwd.service
		systemctl try-restart ngfw-apps.service || true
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
echo "activate-noawait update-initramfs" >"$root/DEBIAN/triggers"
chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/postrm"
mkdir -p build
dpkg-deb --root-owner-group -Zxz --build "$root" "build/ngfw_${version}_$arch.deb"
