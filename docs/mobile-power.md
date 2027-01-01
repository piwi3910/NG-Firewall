# Mobile backup, power and devices

<!-- pictures: set user kid; set device tablet mac 02:00:00:00:00:0a; set monitor internet-ok type ping target 9.9.9.9 interface eth0 -->

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** with the type **Mobile (4G or 5G)**, and put it in the zone of the internet.
    2. **System › Battery backup**: choose where the UPS is connected, then **Save to draft**.
    3. **Policies and objects › Traffic shaping**, part **Speed limits per device**: **Add limit**.
    4. **Network › Interfaces**: edit a port and turn on **Show what is connected here (LLDP)**.

    ![A mobile connection](images/gui/mobile-power/interfaces+wwan0.png)

    ![The settings of a UPS](images/gui/mobile-power/ups~settings.png)

    ![A speed limit for a tablet](images/gui/mobile-power/shaping+kids.png)

=== "Command line"

    ```
    fw# set interface wwan0 type mobile mode none mobile apn internet monitor internet-ok
    fw# set zone outside interface wwan0
    fw# set ups connection usb
    fw# set device-limit kids device tablet with outside download-mbit 20 upload-mbit 5
    fw# set interface eth1 lldp
    ```

- Connect the modem and the UPS first. While they are not there, the firewall
  [does not offer them](hardware.md#what-the-firewall-can-do).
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
