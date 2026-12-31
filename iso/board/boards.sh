# shellcheck shell=bash disable=SC2034 # iso/board/build.sh uses these
# The boards that get an image. To add one, find its configuration in U-Boot,
# describe it here, and name it in docs/boards.md.
#   uboot    configuration of U-Boot, or empty for the Raspberry Pi
#   bl31     Trusted Firmware: a platform of Debian's package, source:PLATFORM
#            to build it from Debian's source, or a file of Rockchip
#   ddr      Rockchip's program that sets up the memory, where no free one exists
#            Both files of Rockchip may be passed on: the LICENSE of its rkbin
#            repository allows to "use, copy, distribute" them. Our image must
#            keep that text, so build.sh puts it on the card. The same goes for
#            the start files of the Raspberry Pi, whose licence allows passing
#            them on unchanged for use on a Raspberry Pi. Check this for others.
#   needs    drivers of the board that Debian's kernel must have
BOARDS="raspberry-pi orangepi-5-plus orangepi-r1-plus-lts orangepi-zero3 bananapi-r2-pro bananapi-m64"

board() {
	uboot='' bl31='' ddr=''
	case $1 in
	raspberry-pi) # 3, 4, 400 and Compute Module 4
		needs="BCMGENET USB_LAN78XX PCIE_BRCMSTB MMC_SDHCI_IPROC MMC_BCM2835" ;;
	orangepi-5-plus)
		uboot=orangepi-5-plus-rk3588 bl31=rk3588_bl31_v1.56.elf
		ddr=rk3588_ddr_lp4_2112MHz_lp5_2400MHz_v1.24.bin
		needs="R8169 PCIE_ROCKCHIP_DW_HOST PHY_ROCKCHIP_SNPS_PCIE3 PHY_ROCKCHIP_NANENG_COMBO_PHY MMC_SDHCI_OF_DWCMSHC MMC_DW_ROCKCHIP" ;;
	orangepi-r1-plus-lts)
		uboot=orangepi-r1-plus-lts-rk3328 bl31=rk3328
		needs="DWMAC_ROCKCHIP MOTORCOMM_PHY USB_RTL8152 MMC_DW_ROCKCHIP" ;;
	orangepi-zero3)
		uboot=orangepi_zero3 bl31=source:sun50i_h616
		needs="DWMAC_SUN8I MOTORCOMM_PHY MMC_SUNXI" ;;
	bananapi-r2-pro)
		uboot=bpi-r2-pro-rk3568 bl31=rk3568_bl31_v1.46.elf
		ddr=rk3568_ddr_1560MHz_v1.26.bin
		needs="DWMAC_ROCKCHIP NET_DSA_MT7530_MDIO MEDIATEK_GE_PHY MMC_DW_ROCKCHIP" ;;
	bananapi-m64)
		uboot=bananapi_m64 bl31=sun50i_a64
		needs="DWMAC_SUN8I REALTEK_PHY MMC_SUNXI" ;;
	*) echo "unknown board: $1. Known: $BOARDS" >&2; return 1 ;;
	esac
}
