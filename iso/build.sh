#!/bin/bash
# Builds the installer ISO from Debian's own netinst ISO, our packages and what
# they need. Runs in Debian 13 on the same architecture, as root:
#   iso/build.sh VERSION
# Needs: apt-utils ca-certificates curl debian-keyring gpgv xorriso
set -euo pipefail
version=$1
arch=$(dpkg --print-architecture)
cd "$(dirname "$0")/.."
work=build/iso-$arch
out=build/kuvryn-guard-$version-$arch.iso
rm -rf "$work"
mkdir -p "$work/packages/partial" build/cache

base=https://cdimage.debian.org/debian-cd/current/$arch/iso-cd
curl -fsSL --retry 3 -o "$work/SHA512SUMS" "$base/SHA512SUMS"
curl -fsSL --retry 3 -o "$work/SHA512SUMS.sign" "$base/SHA512SUMS.sign"
gpgv --keyring /usr/share/keyrings/debian-role-keys.gpg "$work/SHA512SUMS.sign" "$work/SHA512SUMS"
read -r sum name < <(grep -E " debian-13[0-9.]*-$arch-netinst\.iso$" "$work/SHA512SUMS")
netinst=build/cache/$name
[ -f "$netinst" ] || curl -fL --retry 3 --no-progress-meter -o "$netinst" "$base/$name"
echo "$sum  $netinst" | sha512sum -c

# Everything our package needs, so installing works without internet.
debs=()
for p in kvguard kvguard-platform kvguard-ips kvguard-antivirus kvguard-dns-filter kvguard-ai-gateway kvguard-backup; do debs+=("./build/${p}_${version}_$arch.deb"); done
cp "${debs[@]}" "$work/packages/"
touch "$work/status"
sed -i 's/^Components: main$/Components: main non-free-firmware/' /etc/apt/sources.list.d/debian.sources
firmware=()
[ "$arch" = amd64 ] && firmware=(firmware-amd-graphics firmware-intel-graphics)
apt-get update -q
apt-get install -y -q --download-only --no-install-recommends \
	-o Dir::State::status="$PWD/$work/status" -o Dir::Cache::archives="$PWD/$work/packages" \
	-o APT::Sandbox::User=root \
	"${debs[@]}" openssh-server "${firmware[@]}"
rm -rf "$work/packages/partial" "$work/packages/lock"
(cd "$work/packages" && apt-ftparchive packages . >Packages)

if [ "$arch" = arm64 ]; then dir=/install.a64 serial=ttyAMA0; else dir=/install.amd serial=ttyS0; fi
for f in grub.cfg isolinux.cfg; do
	sed "s|@KERNEL@|$dir/vmlinuz|; s|@INITRD@|$dir/initrd.gz|; s|@SERIAL@|$serial|" "iso/$f" >"$work/$f"
done
chmod -R a+rX "$work"
maps=(-map "$work/grub.cfg" /boot/grub/grub.cfg)
[ "$arch" = amd64 ] && maps+=(-map "$work/isolinux.cfg" /isolinux/isolinux.cfg)
rm -f "$out"
xorriso -indev "$netinst" -outdev "$out" -volid "KVGUARD $arch" -boot_image any replay \
	-map iso/preseed.cfg /kvguard/preseed.cfg -map iso/early.sh /kvguard/early.sh -map iso/late.sh /kvguard/late.sh -map iso/mirror.sh /kvguard/mirror.sh -map iso/mirror.templates /kvguard/mirror.templates \
	-map "$work/packages" /kvguard/packages "${maps[@]}" -chown_r 0 /kvguard -- -commit
rm -rf "$work"
(cd build && sha256sum "${out#build/}" >"${out#build/}.sha256")
ls -l "$out"
