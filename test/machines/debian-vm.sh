#!/bin/bash
# Runs scripts of this directory in a virtual machine with Debian, as the firewall has it.
# The machines of GitHub have no drivers for Bluetooth and graphics, and no network card with SR-IOV.
#   test/machines/debian-vm.sh bluetooth.sh graphics.sh sriov.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v qemu-system-x86_64 >/dev/null || { apt-get update -q; apt-get install -qy --no-install-recommends qemu-system-x86 qemu-utils; } >/dev/null
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -o "$work/" ./cmd/kvguard-bluetooth ./cmd/kvguard-update ./cmd/ngfw-cni
curl -fsSL -o "$work/disk" https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2
qemu-img resize -q "$work/disk" 6G
ssh-keygen -q -t ed25519 -N "" -f "$work/key"
mkdir "$work/seed"
echo "instance-id: test" >"$work/seed/meta-data"
printf '#cloud-config\ndisable_root: false\nusers: [{name: root, ssh_authorized_keys: ["%s"]}]\n' "$(cat "$work/key.pub")" >"$work/seed/user-data"
touch "$work/seed/vendor-data"
python3 -m http.server -d "$work/seed" 8123 >/dev/null 2>&1 &
accel=tcg cpu=max
if [ -w /dev/kvm ]; then accel=kvm cpu=host; fi
qemu-system-x86_64 -machine q35 -accel $accel -cpu $cpu -smp 2 -m 1536 -display none -vga none -device ati-vga \
	-device pcie-root-port,id=port1 -device igb,bus=port1,mac=52:54:00:00:00:10 -serial "file:$work/console" \
	-drive "file=$work/disk,if=virtio" -nic user,model=virtio,hostfwd=tcp:127.0.0.1:2223-:22 \
	-smbios type=1,serial='ds=nocloud;s=http://10.0.2.2:8123/' &
inside() { ssh -q -i "$work/key" -p 2223 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 root@127.0.0.1 "$@"; }
for _ in $(seq 120); do
	! inside true || break
	sleep 5
done
inside true || { tail -40 "$work/console"; exit 1; }
tar -c packaging/files packaging/units test/machines -C "$work" kvguard-bluetooth kvguard-update ngfw-cni | inside "mkdir /src && tar -x -C /src"
# The proxy of this machine, if it needs one, is at another address from there.
for script; do inside "http_proxy='${http_proxy:+${http_proxy/127.0.0.1/10.0.2.2}}' /src/test/machines/$script"; done
