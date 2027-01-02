import type { Topic } from "../help";

/** Help behind the question marks of pages/plan.tsx. */
export const texts = {
  ipam: { doc: "address-plan", text: "IP address management: the plan of all subnets, static addresses and DHCP ranges, for all managed firewalls. Interfaces, DHCP, policies, NAT and routes can refer to entries by name." },
  importObjects: { doc: "address-plan#from-address-objects", text: "Static address objects with a single address, range or prefix that fits in IPAM. Import moves the object to IPAM under the same name, so every policy and setting that refers to it stays as it is. A prefix becomes a subnet, an address a host and a range a reserved range. Hosts also get a DNS record under that name. Objects with several values, and those that overlap an entry of IPAM, stay address objects." },
  subnets: { doc: "address-plan", text: "IPv4 and IPv6 prefixes of your network. They can be nested: a site as a /16, with a /24 for each VLAN in it." },
  prefix: { doc: "address-plan", text: "Prefix in CIDR notation, such as `10.1.0.0/16` or `fd00:1::/48`. Within one VRF it may contain other subnets or lie within one, but not overlap in part." },
  gateway: { doc: "address-plan", text: "Address of the firewall in this subnet, which clients use as their default gateway. Empty reserves the first usable address." },
  firewalls: { doc: "address-plan", text: "Managed firewalls that use this subnet. Only they assign addresses from it. Choose several only for a layer 2 network that extends to all of them. Empty inherits the setting of the parent subnet." },
  vrf: { doc: "address-plan", text: "Routing table (VRF) of this subnet. Subnets in different VRFs may overlap." },
  reservedAddresses: { doc: "address-plan", text: "Allocations within subnets: static addresses of devices, DHCP ranges and reserved ranges. Devices also get a DNS record." },
  subnet: { doc: "address-plan", text: "Subnet from which the address comes." },
  use: { doc: "address-plan", text: 
      "- Device: one host with a static address, also registered in DNS\n" +
      "- DHCP: range of the DHCP server, where the subnet is in use and the server has no range of its own\n" +
      "- Reserved: never offered as free",
  },
  address: { doc: "address-plan", text: "Address, such as `10.1.2.10`. For DHCP and reserved also a range, such as `10.1.2.100-10.1.2.199`, or a prefix." },
  mac: { doc: "address-plan", text: "MAC address of the device. The DHCP server then always assigns it this IPv4 address (reservation)." },
  use2: { doc: "address-plan", text: "What the next free address or network is for." },
  count: { doc: "address-plan", text: "Number of consecutive addresses to find. The default is 1." },
  length: { doc: "address-plan", text: "Prefix length of the network to find, such as 24 for 254 hosts or 64 for IPv6." },
} satisfies Record<string, Topic>;
