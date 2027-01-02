#!/bin/bash
# Runs run.py in a virtual machine with the newest installed kernel.
#   test/storage/vm.sh [nfs smb iscsi nvme]
set -euo pipefail
dir=$(cd "$(dirname "$0")/../.." && pwd)
kernel=${KERNEL:-$(basename "$(find /lib/modules -mindepth 1 -maxdepth 1 -name '*[0-9]*' | sort -V | tail -1)")}
mkdir -p "$dir/build"
work=$(mktemp -d "$dir/build/vm.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat >"$work/inside" <<INSIDE
#!/bin/bash
mount -t tmpfs -o size=6G tmpfs /tmp; mount -t tmpfs tmpfs /run; mkdir -p /run/netns
# The machine around keeps its own settings.
for d in /etc /var/lib/nfs; do mkdir -p /tmp/over\$d /tmp/work\$d; mount -t overlay -o lowerdir=\$d,upperdir=/tmp/over\$d,workdir=/tmp/work\$d overlay \$d; done
echo "modules"; for m in nfs nfsd cifs ccm cmac gcm veth; do modprobe \$m || echo "no module \$m"; done
cd "$dir" && timeout 900 python3 test/storage/run.py $*
echo "\$?" >"$work/code"
INSIDE
chmod +x "$work/inside"
kvm=(); [ -w /dev/kvm ] || kvm=(--disable-kvm "--qemu-opts='-cpu max'")
echo "testing on $kernel"
script -qec "vng -v -r $kernel ${kvm[*]} --cpus 2 --memory 4G --user root --rw --exec '$work/inside'" /dev/null </dev/null | stdbuf -o0 tr -d '\r' | grep --line-buffered -v '^\[ *[0-9.]*\] '
exit "$(cat "$work/code" 2>/dev/null || echo 1)"
