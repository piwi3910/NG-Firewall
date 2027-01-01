#!/bin/bash
# Takes an interface down and up in a Debian with systemd-networkd, and checks that addresses,
# routes and the VLAN on top come back. Needs docker.
#   test/watchdog/interface.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
docker build -q ${DOCKER_BUILD:-} -t kvguard-watchdog-test test/watchdog >/dev/null
CGO_ENABLED=0 go test -c -o build/restart.test ./internal/system
c=$(docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp -v "$PWD/build:/build:ro" kvguard-watchdog-test)
trap 'docker rm -f "$c" >/dev/null' EXIT
docker exec -i "$c" bash -eu <<'INSIDE'
for _ in $(seq 30); do systemctl start dbus systemd-networkd 2>/dev/null && break; sleep 1; done
ip link add lan0 type veth peer name far0
ip link set far0 up
mkdir -p /run/systemd/network
cd /run/systemd/network
# Some kernels for tests have no VLANs. A MACVLAN rides on its parent in the same way.
over=VLAN
ip link add link far0 name probe type vlan id 9 2>/dev/null && ip link del probe || over=MACVLAN
[ $over = VLAN ] && more='[VLAN]\nId=20\n' || more='[MACVLAN]\nMode=bridge\n'
printf "[NetDev]\nName=lan0.20\nKind=${over,,}\n$more" >10-lan0.20.netdev
printf '[Match]\nName=lan0\n[Network]\nAddress=10.1.0.1/24\nAddress=2001:db8:1::1/64\nIPv6AcceptRA=no\n%s=lan0.20\n[Route]\nGateway=10.1.0.254\nDestination=10.9.0.0/16\n' $over >10-lan0.network
printf '[Match]\nName=lan0.20\n[Network]\nAddress=10.2.0.1/24\nIPv6AcceptRA=no\n[Route]\nGateway=10.2.0.254\nDestination=10.8.0.0/16\n' >10-lan0.20.network
networkctl reload
all() {
	ip -4 route show 10.9.0.0/16 | grep -q "via 10.1.0.254 dev lan0 " && ip -4 route show 10.8.0.0/16 | grep -q "via 10.2.0.254 dev lan0.20 " &&
		{ [ ! -e /proc/sys/net/ipv6 ] || ip -6 addr show dev lan0 | grep "2001:db8:1::1/64" | grep -vq tentative; }
}
ready() { for _ in $(seq 20); do all && return; sleep 0.5; done; ip addr; ip route; echo "$1" >&2; exit 1; }
ready "The network did not come up"
cp /sys/class/net/lan0/carrier_down_count /tmp/before
KVGUARD_RESTART_INTERFACE=lan0 /build/restart.test -test.run TestRestartInterfaceLive -test.v
ready "Not everything came back"
[ "$(cat /sys/class/net/lan0/carrier_down_count)" -gt "$(cat /tmp/before)" ] || { echo "It was never down" >&2; exit 1; }
echo "PASS"
INSIDE
