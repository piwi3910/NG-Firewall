#!/bin/bash
# Builds the file that brings an installed firewall to this version, without
# internet: our packages, the kernel, and all of Debian that a firewall has.
# Runs in Debian 13 on the same architecture, as root:
#   iso/build-update.sh VERSION [NOTES]
# Needs: apt-utils ca-certificates, build/kvguard-update and the key build/update.key
set -euo pipefail
version=$1 notes=${2:-}
arch=$(dpkg --print-architecture)
cd "$(dirname "$0")/.."
work=build/update-$arch
rm -rf "$work"
mkdir -p "$work/packages/partial"
touch "$work/status"
cp "build/kvguard_${version}_$arch.deb" "build/kvguard-platform_${version}_$arch.deb" "build/kvguard-ips_${version}_$arch.deb" "build/kvguard-antivirus_${version}_$arch.deb" "build/kvguard-dns-filter_${version}_$arch.deb" "build/kvguard-ai-gateway_${version}_$arch.deb" "build/kvguard-backup_${version}_$arch.deb" "$work/packages/"
packaging/build-former.sh "$version" "$arch" "$work/packages"
sed -i 's/^Components: main$/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources
apt-get update -q
more=(grub-efi-arm64)
[ "$arch" = amd64 ] && more=(grub-pc grub-efi-amd64)
extra=()
[ "$arch" = amd64 ] && extra=(intel-microcode amd64-microcode grub-pc-bin firmware-amd-graphics firmware-intel-graphics)
# What a GPU needs before containers can use it.
firmware=
[ "$arch" = amd64 ] && firmware=,firmware-amd-graphics,firmware-intel-graphics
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
build/kvguard-update pack -key build/update.key -version "$version" -arch "$arch" -notes "$notes" \
	-install "ngfw,ngfw-platform,ngfw-ips,ngfw-antivirus,ngfw-dns-filter,ngfw-ai-gateway,ngfw-backup,kvguard,kvguard-platform,kvguard-ips,kvguard-antivirus,kvguard-dns-filter,kvguard-ai-gateway,kvguard-backup,linux-image-$arch$firmware" \
	"$work/packages" "build/kuvryn-guard-$version-$arch.update"
ls -l "build/kuvryn-guard-$version-$arch.update"
