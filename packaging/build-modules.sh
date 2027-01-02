#!/bin/bash
# Builds a Debian package for each module, with its container image inside, so
# that a module can be updated or taken back on its own and needs no internet.
#   packaging/build-modules.sh amd64|arm64 VERSION
# Needs docker, and a processor of that architecture.
set -euo pipefail
arch=$1 version=$2
cd "$(dirname "$0")/.."
mkdir -p build
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"

image() { # stage tag
	docker build -q --platform "linux/$arch" --target "$1" -t "$2" packaging/modules >/dev/null
}

content() { # image; prints a short hash of its files and settings, without times
	# An image with the same content keeps its name, so an update does not have to
	# start the module again.
	local id
	id=$(docker create --platform "linux/$arch" "$1" none)
	{
		docker image inspect -f '{{json .Config}}' "$1"
		docker export "$id" | python3 packaging/modules/content.py
	} | sha256sum | cut -c1-12
	docker rm "$id" >/dev/null
}

package() { # name depends description; stdin continues the description
	local root=$work/$1
	install -Dm644 LICENSE "$root/usr/share/doc/$1/copyright"
	mkdir -p "$root/DEBIAN"
	{
		cat <<CONTROL
Package: $1
Version: $version
Architecture: $arch
Maintainer: Kuvryn Guard <noreply@github.com>
Section: net
Priority: optional
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: $2
Replaces: ngfw, ngfw-platform, ngfw-ips, ngfw-antivirus, ngfw-dns-filter, ngfw-ai-gateway, ngfw-backup
Homepage: https://github.com/azrtydxb/Kuvryn-Guard
Description: $3
CONTROL
		cat
	} >"$root/DEBIAN/control"
	dpkg-deb --root-owner-group -Zxz --build "$root" "build/$1_${version}_$arch.deb"
}

module() { # package module version image
	local dir=$work/$1/usr/share/kvguard/modules
	mkdir -p "$dir"
	docker save "$4" -o "$dir/$2.tar"
	chmod 644 "$dir/$2.tar"
	printf '{ "image": "%s", "version": "%s", "archive": "%s.tar" }\n' "$4" "$3" "$2" >"$dir/$2.json"
}

changes() { # package module repository; what is new in a program of our own
	local file=$work/$1/usr/share/kvguard/modules/$2.changes
	packaging/changes.py "$3" "$commit" >"$file"
	chmod 644 "$file"
	[ -s "$file" ] || rm "$file"
}

# ---- Kubernetes ----
root=$work/kvguard-platform
bin=$root/usr/lib/kvguard/platform
mkdir -p "$bin" "$root/DEBIAN"
image k3s kvguard-k3s
id=$(docker create --platform "linux/$arch" kvguard-k3s)
for f in k3s runc containerd-shim-runc-v2; do docker cp -q "$id:/bin/$f" "$bin/$f"; done
docker rm "$id" >/dev/null
for f in containerd ctr kubectl; do ln -s k3s "$bin/$f"; done
# containerd confines containers with AppArmor, and calls this program.
ln -s /usr/sbin/apparmor_parser "$bin/apparmor_parser"
install -m755 packaging/modules/platform/stop-containers packaging/modules/platform/stop-containerd packaging/modules/platform/former-paths packaging/modules/platform/reserve "$bin/"
install -m644 packaging/modules/platform/kubelet.yaml "$bin/"
install -Dm644 -t "$root/usr/lib/systemd/system" packaging/modules/platform/*.service
install -Dm644 -t "$root/etc/cni/net.d" packaging/modules/platform/10-ngfw.conflist
mkdir -p "$root/opt/cni/bin"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "-s -w" -o "$root/opt/cni/bin/ngfw-cni" ./cmd/ngfw-cni
# The service for storage profiles runs it, for disks on TrueNAS.
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go -C truenas-csi build -trimpath -buildvcs=false -ldflags "-s -w" -o "$bin/truenas-csi" github.com/piwi3910/truenas-csi/cmd/truenas-csi
install -Dm644 "$(go -C truenas-csi list -m -f '{{.Dir}}' github.com/piwi3910/truenas-csi)/LICENSE" "$root/usr/share/doc/kvguard-platform/truenas-csi.txt"
ln -s ngfw-cni "$root/opt/cni/bin/loopback"
image pause ngfw.local/pause:2
k3s=$(docker run --rm --platform "linux/$arch" kvguard-k3s --version | sed -n 's/^k3s version v\([^ ]*\).*/\1/p')
[ -n "$k3s" ]
module kvguard-platform platform "$k3s" ngfw.local/pause:2
cat >"$root/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
if [ "$1" = configure ] && [ -d /run/systemd/system ] && [ -z "$KVGUARD_LIVE" ]; then
	systemctl daemon-reload
	# Containers go on while Kubernetes itself is replaced.
	systemctl try-restart kvguard-platform.service || true
fi
POSTINST
cat >"$root/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
	systemctl stop kvguard-platform.service || true
	systemctl stop kvguard-containers.service || true
fi
PRERM
cat >"$root/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e
if [ "$1" = purge ]; then rm -rf /var/lib/kvguard-platform /etc/rancher/node; fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
POSTRM
chmod 755 "$root"/DEBIAN/*
package kvguard-platform "kvguard, iproute2, procps, mount" "Kubernetes for modules and containers of Kuvryn Guard" <<'TEXT'
 K3s without any network function of its own: it gets no say in addresses,
 routes or firewall rules. It only runs while a module or a container of the
 user needs it.
TEXT

# ---- intrusion prevention ----
image ips kvguard-ips
# Running it once also shows that no library is missing.
suricata=$(docker run --rm --platform "linux/$arch" kvguard-ips -V | sed -n 's/.*version \([0-9.]*\).*/\1/p')
case $suricata in 8.*) ;; *) echo "unexpected Suricata version: $suricata" >&2; exit 1 ;; esac
# Hyperscan, or Vectorscan on arm64, makes inspection about six times as fast.
build=$(docker run --rm --platform "linux/$arch" kvguard-ips --build-info)
grep -q 'Hyperscan support: *yes' <<<"$build" || { echo "Suricata $suricata for $arch has no fast pattern matcher" >&2; exit 1; }
echo "Suricata $suricata for $arch has a fast pattern matcher"
tag=ngfw.local/ips:$suricata-$(content kvguard-ips)
docker tag kvguard-ips "$tag"
module kvguard-ips ips "$suricata" "$tag"
package kvguard-ips "kvguard-platform" "intrusion prevention for Kuvryn Guard" <<'TEXT'
 Suricata in a container, for policies that look for attacks in the traffic
 they allow. It only runs while a policy uses it.
TEXT

# ---- malware scanner ----
image antivirus kvguard-antivirus
# Running them once also shows that no library is missing. Both want a
# configuration, even for that.
clamav=$(docker run --rm --platform "linux/$arch" kvguard-antivirus --config-file=/dev/null --version | sed -n 's/^ClamAV \([0-9.]*\).*/\1/p')
[ -n "$clamav" ]
docker run --rm --platform "linux/$arch" --entrypoint /usr/bin/freshclam kvguard-antivirus --config-file=/dev/null --version
tag=ngfw.local/antivirus:$clamav-$(content kvguard-antivirus)
docker tag kvguard-antivirus "$tag"
module kvguard-antivirus antivirus "$clamav" "$tag"
package kvguard-antivirus "kvguard-platform" "malware scanner for Kuvryn Guard" <<'TEXT'
 ClamAV in a container, for policies that scan downloads. It only runs while a
 policy uses it, and downloads its signatures then.
TEXT

# ---- DNS filter ----
filter() { # stage more...
	docker build --platform "linux/$arch" -f packaging/modules/dnsfilter/Dockerfile --target "$1" "${@:2}" packaging/modules
}
nexora=build/nexora-$arch
# Another commit in the Dockerfile needs other programs.
from=$(sha256sum <packaging/modules/dnsfilter/Dockerfile)
if [ "$(cat "$nexora/built-from" 2>/dev/null)" != "$from" ]; then
	filter nexora -o "type=local,dest=$nexora"
	chmod 755 "$nexora"/nexora-*
	echo "$from" >"$nexora/built-from"
fi
filter filter -q --build-context "nexora=$nexora" -t kvguard-dns-filter >/dev/null
# Running them also shows that no library is missing.
run() { docker run --rm --platform "linux/$arch" --entrypoint "$1" kvguard-dns-filter "${@:2}"; }
run /usr/bin/nexora-engine --version
run /usr/bin/nexora-mgmt version
postgres=$(run /usr/lib/postgresql/17/bin/postgres --version)
echo "$postgres"
commit=$(sed -n 's/.*nexora\.git#\([0-9a-f]\{12\}\).*/\1/p' packaging/modules/dnsfilter/Dockerfile)
[ -n "$commit" ]
tag=ngfw.local/dns-filter:$commit-$(content kvguard-dns-filter)
docker tag kvguard-dns-filter "$tag"
module kvguard-dns-filter dns-filter "$commit" "$tag"
changes kvguard-dns-filter dns-filter azrtydxb/nexora
package kvguard-dns-filter "kvguard-platform" "DNS filtering for Kuvryn Guard" <<'TEXT'
 Nexora in a container, which blocks names of advertising, malware and other
 sites. It only runs while DNS filtering is on.
TEXT

# ---- AI gateway ----
gateway() { # stage more...
	docker build --platform "linux/$arch" -f packaging/modules/aigateway/Dockerfile --target "$1" "${@:2}" packaging/modules
}
fastllm=build/fastllm-$arch
from=$(sha256sum <packaging/modules/aigateway/Dockerfile)
if [ "$(cat "$fastllm/built-from" 2>/dev/null)" != "$from" ]; then
	gateway fastllm -o "type=local,dest=$fastllm"
	chmod 755 "$fastllm/fastllm-proxy"
	echo "$from" >"$fastllm/built-from"
fi
gateway gateway -q --build-context "fastllm=$fastllm" -t kvguard-ai-gateway >/dev/null
docker run --rm --platform "linux/$arch" --entrypoint /usr/bin/fastllm-proxy kvguard-ai-gateway --version
docker run --rm --platform "linux/$arch" --entrypoint /usr/lib/postgresql/17/bin/postgres kvguard-ai-gateway --version
commit=$(sed -n 's/.*Fastllm-proxy\.git#\([0-9a-f]\{12\}\).*/\1/p' packaging/modules/aigateway/Dockerfile)
[ -n "$commit" ]
tag=ngfw.local/ai-gateway:$commit-$(content kvguard-ai-gateway)
docker tag kvguard-ai-gateway "$tag"
module kvguard-ai-gateway ai-gateway "$commit" "$tag"
changes kvguard-ai-gateway ai-gateway azrtydxb/Fastllm-proxy
package kvguard-ai-gateway "kvguard-platform" "AI gateway for Kuvryn Guard" <<'TEXT'
 Fast LLM Proxy in a container: one address for AI services, with limits and
 budgets for each person and device. It only runs while the AI gateway is on.
TEXT

# ---- backups of containers and virtual machines ----
image backup kvguard-backup
velero=$(docker run --rm --platform "linux/$arch" kvguard-backup version --client-only | sed -n 's/.*Version: v\([0-9.]*\).*/\1/p')
[ -n "$velero" ]
tag=ngfw.local/backup:$velero-$(content kvguard-backup)
docker tag kvguard-backup "$tag"
module kvguard-backup backup "$velero" "$tag"
package kvguard-backup "kvguard-platform" "backups of containers and virtual machines for Kuvryn Guard" <<'TEXT'
 Velero in a container, which stores the data of containers and virtual
 machines elsewhere. It only runs while such backups are set up.
TEXT
