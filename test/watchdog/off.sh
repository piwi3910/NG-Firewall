#!/bin/bash
# Turns interfaces off and on again in a Debian with systemd-networkd, with the files that
# internal/render writes: a port with a VLAN on it, a port of a bond and one of a bridge. Needs docker.
#   test/watchdog/off.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
docker build -q ${DOCKER_BUILD:-} -t kvguard-watchdog-test test/watchdog >/dev/null
CGO_ENABLED=0 go test -c -o build/render.test ./internal/render
c=$(docker run -d --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp -v "$PWD/build:/build:ro" kvguard-watchdog-test)
trap 'docker rm -f "$c" >/dev/null' EXIT
docker exec -i "$c" bash -eu <<'INSIDE'
for _ in $(seq 30); do systemctl start dbus systemd-networkd 2>/dev/null && break; sleep 1; done
for p in lan0 bond1 bond2 port; do ip link add $p type veth peer name far-$p; ip link set far-$p up; done
mkdir -p /run/systemd/network
turn() {
	rm -f /run/systemd/network/*
	KVGUARD_OFF_DIR=/run/systemd/network KVGUARD_OFF="$1" /build/render.test -test.run TestInterfaceOffLive >/dev/null
	# As internal/system does after a commit.
	networkctl reload
}
up() { [[ $(ip -o link show dev "$1") == *[\<,]UP[,\>]* ]]; }
on() { up lan0 && up guest && up bond2 && ip -4 addr show dev lan0 | grep -q 10.1.0.1/24 && ip -4 addr show dev guest | grep -q 10.2.0.1/24 && ip -4 route show 10.9.0.0/16 | grep -q 10.1.0.254 && ip link show dev bond2 | grep -q "master lacp" && up port && ip link show dev port | grep -q "master br0"; }
off() { ! up lan0 && ! up guest && ! up bond2 && up bond1 && [ -z "$(ip -4 addr show dev lan0; ip -4 addr show dev guest)" ] && [ -z "$(ip -4 route show 10.9.0.0/16)" ] && ! up port; }
ready() { for _ in $(seq 20); do "$1" && return; sleep 0.5; done; ip addr; ip route; networkctl; echo "$2" >&2; exit 1; }
turn "lan0 bond2 port"
ready off "What is off from the start came up"
turn ""
ready on "The network did not come up"
turn "lan0 bond2 port"
ready off "Not everything went down"
sleep 2; off || { echo "It did not stay down" >&2; exit 1; }
turn ""
ready on "Not everything came back"
echo "PASS"
INSIDE
