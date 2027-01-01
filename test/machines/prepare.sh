#!/bin/bash
# Puts Kubernetes on this machine as the package ngfw-platform does, for
# test/machines/run.sh. For a machine that is thrown away afterwards.
set -euo pipefail
cd "$(dirname "$0")/../.."
bin=/usr/lib/ngfw/platform
mkdir -p "$bin" /opt/cni/bin /etc/cni/net.d /etc/ngfw/generated
docker build -q --target k3s -t ngfw-k3s packaging/modules
docker build -q --target pause -t ngfw.local/pause:2 packaging/modules
id=$(docker create ngfw-k3s)
for f in k3s runc containerd-shim-runc-v2; do docker cp -q "$id:/bin/$f" "$bin/$f"; done
docker rm "$id" >/dev/null
for f in containerd ctr kubectl; do ln -sf k3s "$bin/$f"; done
ln -sf "$(command -v apparmor_parser)" "$bin/apparmor_parser"
install -m755 packaging/modules/platform/stop-containers packaging/modules/platform/stop-containerd "$bin/"
install -m644 packaging/modules/platform/kubelet.yaml "$bin/"
install -m644 packaging/modules/platform/*.service /etc/systemd/system/
install -m644 packaging/modules/platform/10-ngfw.conflist /etc/cni/net.d/
CGO_ENABLED=0 go build -o /opt/cni/bin/ngfw-cni ./cmd/ngfw-cni
ln -sf ngfw-cni /opt/cni/bin/loopback
mkdir -p /usr/share/ngfw/modules
docker save ngfw.local/pause:2 -o /usr/share/ngfw/modules/platform.tar
echo '{ "image": "ngfw.local/pause:2", "version": "test", "archive": "platform.tar" }' >/usr/share/ngfw/modules/platform.json
systemctl daemon-reload

# The network that the firewall would make.
ip link add ngfw-node type dummy
ip addr add 198.18.0.1/32 dev ngfw-node
ip link set ngfw-node up
ip link add vms type bridge
ip addr add 192.168.50.1/24 dev vms
ip link set vms up
sysctl -qw net.ipv4.ip_forward=1 net.bridge.bridge-nf-call-iptables=0 || true
iptables -I FORWARD -i vms -j ACCEPT
iptables -I FORWARD -o vms -j ACCEPT
iptables -t nat -A POSTROUTING -s 192.168.50.0/24 ! -o vms -j MASQUERADE
# The firewall answers names on its address. Here the resolver of this computer does.
dns=$(awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ { print $2; exit }' /run/systemd/resolve/resolv.conf)
for p in udp tcp; do iptables -t nat -A PREROUTING -i vms -d 192.168.50.1 -p "$p" --dport 53 -j DNAT --to-destination "$dns"; done
