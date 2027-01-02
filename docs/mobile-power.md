# Mobile backup, power and devices

<!-- pictures: set monitor internet-ok type ping target 9.9.9.9 interface eth0 -->

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** with the type **Cellular (4G/5G)**, and put it in the zone of the internet.
    2. **System › UPS**: choose where the UPS is connected, then **Save to draft**. For a UPS with
       its own network card, see [A UPS on the network](#a-ups-on-the-network).
    3. **Network › Interfaces**: edit a port and turn on **LLDP**.

    ![A mobile connection](images/gui/mobile-power/interfaces+wwan0.png)

    ![The settings of a UPS](images/gui/mobile-power/ups~settings.png)

=== "Command line"

    ```
    fw# set interface wwan0 type mobile mode none mobile apn internet monitor internet-ok
    fw# set zone outside interface wwan0
    fw# set ups connection usb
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
- **UPS**: on a USB cable, [on the network](#a-ups-on-the-network), or shared by another machine with NUT, such as a NAS.
  The firewall shuts down when the battery has 20 percent or 5 minutes left, and
  a UPS on a cable then switches its outlets off, and on again with the power. A
  monitor of the type `ups` runs actions during a power cut.
- **Speed limits** for single devices are part of the policies, see
  [Limit each device](bandwidth.md#limit-each-device).
- **LLDP** shows which switch and port each interface is connected to, also on the
  [network map](devices.md#complete-the-map). Leave it
  off towards the internet, because it also tells the name of this firewall.

`show mobile`, `show ups` and `show lldp` tell the state.

## A UPS on the network

A UPS with its own network card, such as one of APC, Eaton or CyberPower, needs no
cable to the firewall. The firewall asks it over SNMP and finds out the brand by itself.

First turn on SNMP on the web page of the UPS. Use version 3 if the card has it, with
a user that may only read. Then enter the same here:

=== "Web interface"

    1. **System › UPS**: choose **SNMP**.
    2. Enter the address of the UPS, the SNMP user and its password. **Authentication** and
       **Privacy protocol** must be the same as on the UPS.
    3. **Save to draft**, then commit. After up to a minute, **State** shows the model and the battery.

    ![The settings of a UPS with a network card](images/gui/mobile-power/ups~settings--network.png)

=== "Command line"

    ```
    fw# set ups connection snmp server 192.168.1.6
    fw# set ups username firewall password "a-long-password" encryption-password "another-password"
    ```

    An older card that only has version 1 takes `snmp-version v1 community public` instead of the
    user and the passwords.

- Give the UPS a fixed address. Put the switch between the UPS and the firewall on the UPS too: when the
  UPS goes silent for a minute during a power cut, the firewall shuts down to be safe.
- Versions 1 and 2c send the community and all values unencrypted. Use them only in a network you trust.
- The firewall only reads. It does not switch the outlets of such a UPS off, because other machines may hang on it.
  If the power returns before the battery is empty, the firewall stays off until somebody turns it on.
- `show ups` tells why when the UPS does not answer.

## When the firewall shuts down

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `ups shutdown-percent` | Shut down when the battery has this much charge left or less, 20 unless set |
| `ups shutdown-minutes` | Shut down when the battery lasts this many minutes or less, 5 unless set |
| `ups only-warn` | Never shut down |
| `ups keep-outlets` | Leave the outlets of the UPS on after the shutdown. Otherwise they go off and come back with the power, so the firewall starts again by itself |
| `mobile roaming` | Mobile interface: also connect to other networks abroad, which can be expensive |
