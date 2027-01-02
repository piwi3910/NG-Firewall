#!/bin/bash
# Puts Kubernetes on this machine as the package kvguard-platform does, for
# test/machines/run.sh. For a machine that is thrown away afterwards.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin=/usr/lib/kvguard/platform
mkdir -p "$bin" /opt/cni/bin /etc/cni/net.d /etc/kvguard/generated
docker build -q --target k3s -t kvguard-k3s packaging/modules
docker build -q --target pause -t ngfw.local/pause:2 packaging/modules
id=$(docker create kvguard-k3s)
for f in k3s runc containerd-shim-runc-v2; do docker cp -q "$id:/bin/$f" "$bin/$f"; done
docker rm "$id" >/dev/null
for f in containerd ctr kubectl; do ln -sf k3s "$bin/$f"; done
ln -sf "$(command -v apparmor_parser)" "$bin/apparmor_parser"
install -m755 packaging/modules/platform/stop-containers packaging/modules/platform/stop-containerd packaging/modules/platform/former-paths packaging/modules/platform/reserve "$bin/"
install -m644 packaging/modules/platform/kubelet.yaml "$bin/"
install -m644 packaging/modules/platform/*.service /etc/systemd/system/
install -m644 packaging/modules/platform/10-ngfw.conflist /etc/cni/net.d/
CGO_ENABLED=0 go build -o /opt/cni/bin/ngfw-cni ./cmd/ngfw-cni
ln -sf ngfw-cni /opt/cni/bin/loopback
mkdir -p /usr/share/kvguard/modules
docker save ngfw.local/pause:2 -o /usr/share/kvguard/modules/platform.tar
echo '{ "image": "ngfw.local/pause:2", "version": "test", "archive": "platform.tar" }' >/usr/share/kvguard/modules/platform.json
install -m644 packaging/units/dev-kvguard.mount /etc/systemd/system/
systemctl daemon-reload

# The network that the firewall would make.
ip link add ngfw-node type dummy
ip addr add 198.18.0.1/32 dev ngfw-node
ip link set ngfw-node up
ip link add vms type bridge
ip addr add 192.168.50.1/24 dev vms
ip link set vms up
# A port with a device on its cable.
ip netns add device
ip link add lan0 type veth peer name eth0 netns device
ip addr add 192.168.60.1/24 dev lan0
ip link set lan0 up
ip -n device addr add 192.168.60.20/24 dev eth0
ip -n device link set eth0 up
sysctl -qw net.ipv4.ip_forward=1 net.bridge.bridge-nf-call-iptables=0 || true
for p in vms/192.168.50 lan0/192.168.60; do
  iptables -I FORWARD -i "${p%/*}" -j ACCEPT
  iptables -I FORWARD -o "${p%/*}" -j ACCEPT
  iptables -t nat -A POSTROUTING -s "${p#*/}.0/24" ! -o "${p%/*}" -j MASQUERADE
done
# The firewall answers names on its address. Here the resolver of this computer does.
dns=$(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ { print $2; exit }' /run/systemd/resolve/resolv.conf)
for p in udp tcp; do
  iptables -t nat -A PREROUTING -i vms -d 192.168.50.1 -p "$p" --dport 53 -j DNAT --to-destination "$dns"
  iptables -t nat -A PREROUTING -i lan0 -d 192.168.60.1 -p "$p" --dport 53 -j DNAT --to-destination "$dns"
done
