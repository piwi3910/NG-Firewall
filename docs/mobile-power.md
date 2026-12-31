# Mobile backup, power and devices

```
fw# set interface wwan0 type mobile mode none mobile apn internet monitor internet-ok
fw# set zone outside interface wwan0
fw# set ups connection usb
fw# set device-limit kids device tablet with outside download-mbit 20 upload-mbit 5
fw# set interface eth1 lldp
```

- **4G and 5G** modems that ModemManager supports connect as an interface of the
  type `mobile`. Put it in the zone of the internet. It takes over when no other
  connection has a link, or while a monitor is down, which must test something on
  the internet over the main connection. With `on-demand` it uses no data before
  that. Connections start again when the line changes. IPv6 goes along
  when the mobile network has it, under the address of this firewall. With SD-WAN
  it carries IPv4 only. As a
  default line of SD-WAN it is always connected, and SD-WAN decides when it is used. USB
  sticks that behave like a small router are ordinary ports with DHCP.
- **UPS**: on a USB cable, or shared by another machine with NUT, such as a NAS.
  The firewall shuts down when the battery has 20 percent or 5 minutes left, and
  a UPS on a cable then switches its outlets off, and on again with the power. A
  monitor of the type `ups` runs actions during a power cut.
- **Speed limits** hold for each device on its own. More than the limit is
  dropped, so the line can still fill up: use traffic shaping for calls and
  games. A limit on a zone or an address object counts every address by itself,
  and a device often has several with IPv6. Name the device to add them up.
  Limited devices skip the fast path. Decrypted web traffic is not limited.
- **LLDP** shows which switch and port each interface is connected to. Leave it
  off towards the internet, because it also tells the name of this firewall.

`show mobile`, `show ups` and `show lldp` tell the state.
