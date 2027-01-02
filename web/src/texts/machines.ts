import type { Topic } from "../help";

/** Help behind the question marks of pages/machines.tsx. */
export const texts = {
  virtualMachines: { doc: "virtual-machines", text: "KVM virtual machines on the firewall, run by KubeVirt. Each has its own address in the network of an interface, and the policies of that zone apply.\n\nCommitted changes restart the machine, except for its description. The network and address can be changed at any time: the disks are kept, and policies for the machine follow." },
  name: { doc: "virtual-machines#install-from-an-iso-file", text: "Checksum that the publisher states next to the download. If it differs, the file is refused." },
  name2: { doc: "virtual-machines", text: "Name of the machine: lowercase letters, digits and dashes. It is also its hostname." },
  sizeGb: { doc: "virtual-machines#what-to-know", text: "Size in GB, 1 to 65536. The default is 20. It can be enlarged later, but not reduced." },
  interface: { doc: "virtual-machines#network-and-address", text: "Network to which the virtual network card is connected: a port, VLAN, bond or bridge. The zone of the interface decides about its traffic. A bridge without members isolates machines from other devices and from each other, unless a policy allows it." },
  address: { doc: "virtual-machines#network-and-address", text: "IPv4 address of the machine, or the name of an allocation in IPAM. The machine gets it through DHCP. `auto` takes a free one. In a network where another router runs DHCP, choose one that it does not assign." },
  otherAddresses: { doc: "virtual-machines#routers-and-clusters-in-a-machine", text: "The firewall drops packets from the machine whose source IP or MAC address is not its own (anti-spoofing). Turn this on for a virtual router, a VPN gateway, or a cluster with floating addresses such as MetalLB or VRRP.\n\nThe machine can then also take over the address of another device in its network and receive its traffic. Off by default." },
  cpus: { doc: "virtual-machines#what-the-firewall-needs", text: "Number of virtual CPUs, 1 to 64. The default is 2. They share the processor with the firewall." },
  memoryMb: { doc: "virtual-machines#what-the-firewall-needs", text: "Memory in MB, 256 or more. The default is 2048. It is reserved while the machine runs, with about 250 MB of overhead." },
  diskGb: { doc: "virtual-machines#what-to-know", text: "Size of the system disk in GB. The default is 20. It can be enlarged later, but not reduced." },
  image: { doc: "virtual-machines#ready-made-systems", text: "URL of a cloud image in qcow2 or raw format, also compressed with xz or gz. It is copied to the disk once, when the disk is created. Empty creates an empty disk." },
  installer: { doc: "virtual-machines#install-from-an-iso-file", text: "URL of an ISO image to install from, in place of a cloud image. The machine boots from it while its disk is empty. Remove it after the installation." },
  login: { doc: "virtual-machines#the-first-start", text: "User that cloud-init creates at the first boot, with sudo. Works only with images that contain cloud-init." },
  password: { doc: "virtual-machines#the-first-start", text: "Password of this user, set at the first boot. Prefer SSH keys if the machine can be reached from other networks." },
  sshKeys: { doc: "virtual-machines#the-first-start", text: "Public SSH keys for this user, one on each line, such as `ssh-ed25519 AAAA… me`." },
  setup: { doc: "virtual-machines#the-first-start", text: "User data for cloud-init at the first boot: a shell script that starts with `#!`, or a configuration that starts with `#cloud-config`. Later changes have no effect on a machine that has booted." },
  disks: { doc: "virtual-machines", text: "Additional virtual disks. They are empty at first, and have to be formatted in the machine." },
  name3: { doc: "virtual-machines", text: "Name of the disk: lowercase letters, digits and dashes, such as `data`." },
  firmware: { doc: "virtual-machines#install-from-an-iso-file", text: "BIOS, UEFI, or UEFI with Secure Boot. The default is BIOS, and UEFI on arm64. Windows 11 requires Secure Boot. An installed system usually does not boot any more after a change." },
  devices: { doc: "virtual-machines#install-from-an-iso-file", text: 
      "- VirtIO: paravirtualised and fast. Linux has the drivers, Windows needs them installed\n" +
      "- SATA and e1000e: slower, but works with any system without drivers",
  },
  imageSha256: { doc: "virtual-machines", text: "SHA-256 checksum of the image. If it differs, the image is refused." },
  installerSha256: { doc: "virtual-machines#install-from-an-iso-file", text: "SHA-256 checksum of the ISO image. If it differs, the image is refused." },
  tpm: { doc: "virtual-machines#install-from-an-iso-file", text: "Virtual TPM 2.0, as Windows 11 requires. Its state is lost when the machine restarts, so do not use it for BitLocker or other disk encryption." },
} satisfies Record<string, Topic>;
