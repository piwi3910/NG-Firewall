#!/bin/bash
# Builds the file that brings an installed firewall to this version, without
# internet: our packages, the kernel, and all of Debian that a firewall has.
# Runs in Debian 13 on the same architecture, as root:
#   iso/build-update.sh VERSION [NOTES]
# Needs: apt-utils ca-certificates, build/ngfw-update and the key build/update.key
set -euo pipefail
version=$1 notes=${2:-}
arch=$(dpkg --print-architecture)
cd "$(dirname "$0")/.."
work=build/update-$arch
rm -rf "$work"
mkdir -p "$work/packages/partial"
touch "$work/status"
cp "build/ngfw_${version}_$arch.deb" "build/ngfw-platform_${version}_$arch.deb" "build/ngfw-ips_${version}_$arch.deb" "build/ngfw-antivirus_${version}_$arch.deb" "build/ngfw-dns-filter_${version}_$arch.deb" "build/ngfw-ai-gateway_${version}_$arch.deb" "build/ngfw-backup_${version}_$arch.deb" "$work/packages/"
sed -i 's/^Components: main$/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources
apt-get update -q
more=(grub-efi-arm64)
[ "$arch" = amd64 ] && more=(grub-pc grub-efi-amd64)
extra=()
[ "$arch" = amd64 ] && extra=(intel-microcode amd64-microcode grub-pc-bin)
apt-get install -y -q --download-only --no-install-recommends \
	-o Dir::State::status="$PWD/$work/status" -o Dir::Cache::archives="$PWD/$work/packages" \
	-o APT::Sandbox::User=root \
	"./$work"/packages/*.deb openssh-server "linux-image-$arch" initramfs-tools dosfstools \
	"grub-efi-$arch-signed" shim-signed firmware-realtek firmware-bnx2 firmware-bnx2x "${extra[@]}" \
	'?or(?priority(required),?priority(important))'
# These exclude each other, so they cannot be part of the list above.
(cd "$work/packages" && apt-get download -q -o APT::Sandbox::User=root "${more[@]}")
rm -rf "$work/packages/partial" "$work/packages/lock"
(cd "$work/packages" && apt-ftparchive packages . >Packages)
build/ngfw-update pack -key build/update.key -version "$version" -arch "$arch" -notes "$notes" \
	-install "ngfw,ngfw-platform,ngfw-ips,ngfw-antivirus,ngfw-dns-filter,ngfw-ai-gateway,ngfw-backup,linux-image-$arch" \
	"$work/packages" "build/kuvryn-guard-$version-$arch.update"
ls -l "build/kuvryn-guard-$version-$arch.update"
