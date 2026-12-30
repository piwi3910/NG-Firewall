#!/bin/bash
# Builds disk images for small ARM boards from Debian and our packages. All of
# them hold the same system. Only the boot loader and device trees differ. Runs
# in Debian 13 on arm64, as root, with access to loop devices:
#   iso/board/build.sh VERSION [BOARD...]
# "none" as a board makes only the system without a boot loader, for tests.
# Needs: arm-trusted-firmware bc bison btrfs-progs ca-certificates curl
#   device-tree-compiler dosfstools dpkg-dev e2fsprogs fdisk flex gcc libc6-dev
#   libgnutls28-dev libssl-dev make mmdebstrap mtools python3-dev
#   python3-pyelftools python3-setuptools swig u-boot-rpi xz-utils
# With COMPRESS= the images are left as they are.
set -euo pipefail
version=$1
shift
cd "$(dirname "$0")/../.."
here=iso/board
# shellcheck source=iso/board/boards.sh
. $here/boards.sh
[ $# -gt 0 ] || read -ra BOARD_LIST <<<"$BOARDS"
[ $# = 0 ] || BOARD_LIST=("$@")
work=$PWD/build/boards
disk=$work/system.img
root=$work/root
mkdir -p "$work"

# ---- The system, the same for all boards ----
# An MBR partition table, because the first Raspberry Pis read nothing else, and
# room for boot loaders before the first partition.
MB=$((1024 * 1024))
BOOT_START=$((16 * MB)) BOOT_SIZE=$((496 * MB))
CONF_START=$((512 * MB)) CONF_SIZE=$((1024 * MB))
ROOT_START=$((1536 * MB)) ROOT_SIZE=$((5120 * MB))
loops=()
cleanup() {
	umount -R "$root" 2>/dev/null || true
	for l in "${loops[@]}"; do losetup -d "$l" 2>/dev/null || true; done
	loops=()
}
trap cleanup EXIT

system() {
	rm -f "$disk"
	truncate -s $((ROOT_START + ROOT_SIZE)) "$disk"
	sfdisk -q "$disk" <<-TABLE
		label: dos
		start=$((BOOT_START / 512)), size=$((BOOT_SIZE / 512)), type=c, bootable
		start=$((CONF_START / 512)), size=$((CONF_SIZE / 512)), type=83
		start=$((ROOT_START / 512)), size=$((ROOT_SIZE / 512)), type=83
	TABLE
	local l
	for part in "$BOOT_START $BOOT_SIZE" "$CONF_START $CONF_SIZE" "$ROOT_START $ROOT_SIZE"; do
		read -r start size <<<"$part"
		l=$(losetup --find --show --offset "$start" --sizelimit "$size" "$disk")
		loops+=("$l")
	done
	local boot=${loops[0]} conf=${loops[1]} sys=${loops[2]}
	mkfs.vfat -F 32 -n NGFW "$boot" >/dev/null
	mkfs.ext4 -q -L ngfw-config "$conf"
	mkfs.btrfs -q -L ngfw-system "$sys"

	# The same subvolume as Debian's installer makes.
	mkdir -p "$root"
	local options=noatime,compress=zstd
	mount "$sys" "$root"
	btrfs -q subvolume create "$root/@rootfs"
	umount "$root"
	mount -o "$options,subvol=@rootfs" "$sys" "$root"

	mmdebstrap --mode=root --variant=important --components=main,non-free-firmware \
		--include=linux-image-arm64,grub-efi-arm64,initramfs-tools,btrfs-progs,dosfstools,fdisk,zstd,openssh-server,ca-certificates,python3-minimal,fake-hwclock,firmware-realtek \
		trixie "$root" "deb http://deb.debian.org/debian trixie main non-free-firmware" \
		"deb http://deb.debian.org/debian trixie-updates main non-free-firmware" \
		"deb http://security.debian.org/debian-security trixie-security main non-free-firmware"

	mkdir -p "$root/boot/efi" "$root/var/lib/ngfw"
	mount "$boot" "$root/boot/efi"
	mount "$conf" "$root/var/lib/ngfw"
	for d in dev dev/pts proc sys; do mount --bind "/$d" "$root/$d"; done
	uuid() { blkid -s UUID -o value "$1"; }
	cat >"$root/etc/fstab" <<-FSTAB
		UUID=$(uuid "$sys") / btrfs $options,subvol=@rootfs 0 0
		UUID=$(uuid "$conf") /var/lib/ngfw ext4 noatime 0 2
		UUID=$(uuid "$boot") /boot/efi vfat umask=0077,nofail 0 2
	FSTAB
	echo ngfw >"$root/etc/hostname"
	printf '127.0.0.1 localhost\n127.0.1.1 ngfw.home.arpa ngfw\n::1 localhost ip6-localhost ip6-loopback\n' >"$root/etc/hosts"

	mkdir "$root/opt/ngfw-packages"
	cp build/{ngfw,ngfw-platform,ngfw-ips}_"${version}"_arm64.deb "$root/opt/ngfw-packages/"
	in_system apt-get update -q
	in_system sh -c "apt-get install -y -q --no-install-recommends /opt/ngfw-packages/*.deb"
	rm -r "$root/opt/ngfw-packages"
	in_system apt-get clean
	rm -rf "$root"/var/lib/apt/lists/*

	install -m755 $here/files/board "$root/usr/lib/ngfw/board"
	install -m644 -t "$root/etc/systemd/system" $here/files/*.service
	install -Dm755 /dev/stdin "$root/usr/lib/ngfw/update-confirmed.d/board" <<-'HOOK'
		#!/bin/sh
		exec /usr/lib/ngfw/board device-trees
	HOOK
	in_system systemctl enable ngfw-board.service ngfw-board-admin.service

	# The menu is text: not every board shows graphics this early.
	mkdir -p "$root/etc/default/grub.d"
	printf 'GRUB_TIMEOUT=3\nGRUB_TERMINAL=console\n' >"$root/etc/default/grub.d/ngfw.cfg"
	# Later versions of Debian's package install themselves the same way.
	in_system debconf-set-selections <<-'ANSWERS'
		grub-efi-arm64 grub2/force_efi_extra_removable boolean true
		grub-efi-arm64 grub2/update_nvram boolean false
	ANSWERS
	in_system grub-install --target=arm64-efi --efi-directory=/boot/efi --removable --no-nvram \
		--modules="part_msdos part_gpt fat ext2 btrfs search_fs_uuid"
	in_system update-grub
	if ! grep -q "vmlinuz.*root=" "$root/boot/grub/grub.cfg"; then
		echo "the boot menu has no Linux:" >&2
		ls -l "$root/boot" >&2
		return 1
	fi

	# Every firewall makes its own.
	rm -f "$root"/etc/ssh/ssh_host_* "$root/var/lib/dbus/machine-id" "$root/var/lib/systemd/random-seed"
	: >"$root/etc/machine-id"
	in_system passwd -l root
	cp $here/files/ngfw-setup.txt "$root/boot/efi/"
	in_system /usr/lib/ngfw/take-over --yes
	# For the boards, after the system is unmounted.
	rm -rf "$work/trees" "$work/kernel-config"
	cp -r "$root"/usr/lib/linux-image-*/ "$work/trees"
	cp "$root"/boot/config-* "$work/kernel-config"
	df -h "$root" "$root/boot/efi"
	cleanup
}

in_system() { env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive chroot "$root" "$@"; }

# ---- Boot loaders ----
source_of() { # Debian source package; prints its directory
	local dir=$work/src/$1
	if [ ! -d "$dir" ]; then
		mkdir -p "$work/src"
		(cd "$work/src" && apt-get source -q --only-source "$1" && mv "$1"-*/ "$1") >&2
	fi
	echo "$dir"
}

rockchip() { # file; prints its path
	local out=$work/rockchip/$1
	if [ ! -f "$out" ]; then
		mkdir -p "$work/rockchip"
		local at=bin/rk35/$1
		if [ "$1" = LICENSE ]; then at=LICENSE; fi
		curl -fsSL --retry 3 -o "$out.part" "https://raw.githubusercontent.com/rockchip-linux/rkbin/3e288fe814e059dd06833495f845cab04ac20a5c/$at"
		sum=$(awk -v f="$1" '$2 == f { print $1 }' $here/rockchip.sha256)
		echo "$sum  $out.part" | sha256sum -c >&2
		mv "$out.part" "$out"
	fi
	echo "$out"
}

boot_loader() { # board; leaves u-boot.img and sets where it goes
	local out=$work/uboot-$1 args=() src
	case $bl31 in
	source:*)
		src=$(source_of arm-trusted-firmware)
		make -s -C "$src" PLAT="${bl31#source:}" DEBUG=0 bl31 >"$work/tf-a.log" 2>&1 || { tail -30 "$work/tf-a.log" >&2; return 1; }
		args+=(BL31="$src/build/${bl31#source:}/release/bl31.bin") ;;
	rk*_*) args+=(BL31="$(rockchip "$bl31")") ;;
	rk*) args+=(BL31="/usr/lib/arm-trusted-firmware/$bl31/bl31.elf") ;;
	*) args+=(BL31="/usr/lib/arm-trusted-firmware/$bl31/bl31.bin") ;;
	esac
	if [ -n "$ddr" ]; then args+=(ROCKCHIP_TPL="$(rockchip "$ddr")"); fi
	# The chip that manages power in standby, which a firewall has no use for.
	args+=(SCP=/dev/null)
	src=$(source_of u-boot)
	make -s -C "$src" O="$out" "${uboot}_defconfig"
	make -s -j"$(nproc)" -C "$src" O="$out" "${args[@]}" >"$out.log" 2>&1 || { tail -30 "$out.log" >&2; return 1; }
	if [ -f "$out/u-boot-rockchip.bin" ]; then
		loader=$out/u-boot-rockchip.bin offset=$((32 * 1024))
	else
		loader=$out/u-boot-sunxi-with-spl.bin offset=$((8 * 1024))
	fi
	[ $((offset + $(stat -c %s "$loader"))) -lt $BOOT_START ]
	# The path below /dtb where this U-Boot looks for the device tree.
	tree=$(strings "$out/u-boot.bin" | sed -n 's/^fdtfile=//p')
	[ -n "$tree" ]
}

image() { # board
	board "$1"
	for option in $needs; do
		grep -q "^CONFIG_$option=[ym]" "$work/kernel-config" || { echo "$1: Debian's kernel has no CONFIG_$option" >&2; return 1; }
	done
	local out=build/ng-firewall-$version-$1.img
	local fat=$out@@$BOOT_START
	rm -f "$out" "$out".*
	cp --sparse=always "$disk" "$out"
	if [ -n "$uboot" ]; then
		boot_loader "$1"
		dd if="$loader" of="$out" bs=1024 seek=$((offset / 1024)) conv=notrunc status=none
		local dir=dtb path=${tree%/*}
		mmd -i "$fat" ::/dtb
		for d in ${path//\// }; do dir=$dir/$d; mmd -i "$fat" "::/$dir"; done
		mcopy -i "$fat" "$(find "$work/trees" -name "${tree##*/}" | grep .)" "::/$dir/"
		if [ -n "$ddr" ]; then mcopy -i "$fat" "$(rockchip LICENSE)" ::/rockchip-license.txt; fi
	else
		raspberry_firmware
		mcopy -i "$fat" $here/config.txt /usr/lib/u-boot/rpi_arm64/u-boot.bin "$work"/firmware/* ::/
		mcopy -i "$fat" "$work"/trees/broadcom/bcm2837-rpi-{3,cm3,zero-2}*.dtb "$work"/trees/broadcom/bcm2711-rpi-*.dtb ::/
	fi
	if [ "${COMPRESS-yes}" ]; then
		xz -T0 -6 "$out"
		out=$out.xz
	fi
	(cd build && sha256sum "${out#build/}" >"${out#build/}.sha256")
	ls -l "$out"
}

raspberry_firmware() {
	local dir=$work/raspi-firmware
	rm -rf "$dir" "$work/firmware"
	mkdir -p "$dir" "$work/firmware"
	(cd "$dir" && apt-get download -q raspi-firmware && dpkg-deb -x raspi-firmware_*.deb .)
	cp "$dir"/usr/lib/raspi-firmware/{bootcode.bin,start.elf,fixup.dat,start4.elf,fixup4.dat} "$work/firmware/"
	cp "$dir/usr/share/doc/raspi-firmware/copyright" "$work/firmware/firmware-license.txt"
}

system
for b in "${BOARD_LIST[@]}"; do
	[ "$b" = none ] || image "$b"
done
