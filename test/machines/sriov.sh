#!/bin/bash
# Gives virtual functions of a network card to containers, as Kubernetes asks for it. The
# card is an Intel 82576 that QEMU makes. debian-vm.sh runs this in a virtual machine.
set -euo pipefail
cd "$(dirname "$0")/../.."
port=$(grep -l 52:54:00:00:00:10 /sys/class/net/*/address | cut -d/ -f5)
numvfs=/sys/class/net/$port/device/sriov_numvfs
trap 'ip -d link; ip -n one -d addr || true; dmesg | tail -20' ERR
ip link set "$port" up
ip link add apps type bridge
ip addr add 192.168.50.1/24 dev apps
ip link set apps up
ip link add link "$port" name lan type vlan id 10
ip addr add 10.0.10.1/24 dev lan
ip link set lan up
# As ContainerMAC in internal/render/isolation.go.
mac() { printf %s "$1-0" | sha256sum | sed -E 's/^(..)(..)(..)(..)(..).*/02:\1:\2:\3:\4:\5/'; }
mkdir -p /etc/kvguard/generated
cat >/etc/kvguard/generated/container-networks.json <<JSON
{
  "one-0": {"bridge": "apps", "apart": true, "mac": "$(mac one)", "address": "192.168.50.10/24", "gateway": "192.168.50.1", "functions": [
    {"name": "fast", "port": "$port", "of": 2, "mac": "02:00:00:00:00:01", "vlan": 10, "address": "10.0.10.11/24", "gateway": "10.0.10.1"}]},
  "two-0": {"bridge": "apps", "apart": true, "mac": "$(mac two)", "address": "192.168.50.11/24", "gateway": "192.168.50.1", "functions": [
    {"name": "fast", "port": "$port", "of": 2, "mac": "02:00:00:00:00:02", "vlan": 10, "address": "10.0.10.12/24"}]},
  "other-0": {"bridge": "apps", "apart": true, "mac": "$(mac other)", "address": "192.168.50.12/24", "gateway": "192.168.50.1", "functions": [
    {"name": "fast", "port": "$port", "of": 2, "mac": "02:00:00:00:00:03", "vlan": 20, "address": "10.0.10.13/24"}]}
}
JSON
cni() { # command container
	CNI_COMMAND=$1 CNI_CONTAINERID=$2 CNI_NETNS=/run/netns/$2 CNI_IFNAME=eth0 CNI_ARGS="K8S_POD_NAME=$2-0" ./ngfw-cni <<<'{"cniVersion":"1.0.0"}'
}
reaches() { for _ in $(seq 20); do ! ip netns exec "$1" ping -qc1 -W1 "$2" >/dev/null || return 0; done; return 1; }
for c in one two other; do ip netns add $c; done

# The port has none yet, so Kubernetes has to ask again.
if cni ADD one; then exit 1; fi
echo 2 >"$numvfs"
cni ADD one
cni ADD two
ip -n one -d link show fast
ip -n one link show fast | grep -q 02:00:00:00:00:01
ip -n one route | grep "^default via 10.0.10.1 dev fast"
ip -n two route | grep "^default via 192.168.50.1 dev eth0"
test "$(ip netns exec one sysctl -n net.ipv6.conf.eth0.accept_ra_defrtr net.ipv6.conf.fast.accept_ra_defrtr | xargs)" = "0 1"
ip link show "$port" | grep "vf 0 .*02:00:00:00:00:01.*vlan 10.*spoof checking on"
reaches one 10.0.10.1  # the firewall in that VLAN
reaches one 10.0.10.12 # the other container, through the card
reaches one 192.168.50.1

# Both are taken.
if cni ADD other; then exit 1; fi
if ip link show | grep -q "alias other"; then exit 1; fi
# One that ends leaves its function to the next one, which is in another VLAN.
cni DEL two
test -z "$(ip -n two -o link show fast 2>/dev/null)"
ip netns del two
cni ADD other
if ip netns exec other ping -qc3 -W1 10.0.10.11 >/dev/null; then echo "left its VLAN"; exit 1; fi
# Without its container's end being told, Linux takes it back.
ip netns del one
ip netns add one
for _ in $(seq 20); do ! cni ADD one || break; sleep 1; done
reaches one 10.0.10.1
cni DEL one
cni DEL other
# The card takes its functions back, also after use.
echo 0 >"$numvfs"
echo "SR-IOV works"
