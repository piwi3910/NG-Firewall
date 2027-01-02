# Network integrations

Link the firewall to switches and access points of other makers, or to their controller. It then knows at which
port or Wi-Fi network each device is, creates new VLANs there, and checks that both fit together. It can also turn
[interfaces on and off and reboot devices](#enable-and-disable-interfaces-and-reboot-devices), by hand or when something fails.

The ports and the Wi-Fi card of the firewall itself are not here but under **Network › Interfaces**, see
[internet and networks](home-network.md) and [Wi-Fi](wifi.md).

| | Address | Sign in with |
| --- | --- | --- |
| **UniFi Network** | The console, or your own server with port 8443 | An API key. A server without UniFi OS has none, so use a local account there |
| **TP-Link Omada** 6 | The controller, usually port 8043 | An API key, or the client ID and secret of an application with client mode |
| **MikroTik** with RouterOS 7 | Each switch by itself | A user of the switch that may use the REST API. It needs the service `www-ssl` |
| **OpenWrt** 21.02 or newer | Each device by itself | The user root, with the file below |
| **SONiC** with its management framework, such as Enterprise SONiC of Dell | Each switch by itself | A user with the role admin |
| **Cisco Meraki** | Empty | An API key of the dashboard |
| **Zyxel Nebula** | Empty | An API key |
| **HPE Aruba Networking Central** | The API of your region, such as `de1.api.central.arubanetworks.com` | Client ID and client secret |
| **RUCKUS One** | The API of your region, such as `api.eu.ruckus.cloud` | Client ID and client secret of an application token, and the tenant ID as the site |
| **Any other switch** with SNMP | Each switch by itself | A user of SNMP version 3 with SHA and AES, with one password for both. Or the community of version 2c |

The API key of UniFi has the rights of the person who made it, so an administrator of the site has to make it.
Current versions of UniFi OS take it for all settings, which Ubiquiti does not document. Older ones take it only
for devices and VLANs. The firewall finds out by itself, and the check tells you if it also needs a local account.

The firewall must reach that address, and the account needs the right to change settings.

With Aruba, RUCKUS One and switches with SNMP, the firewall creates no VLANs and changes none. It tells you what to
check by hand. The community of SNMP version 2c
crosses the network unencrypted, so prefer version 3.

The services in the cloud are asked every two minutes, and tell of a new device some minutes later than a switch
in your network. NETGEAR Insight has no API, so use SNMP for its switches.

OpenWrt needs a file that says what the firewall may do. Copy [kuvryn-guard.json](files/kuvryn-guard.json) to
`/usr/share/rpcd/acl.d/` on the device, and run `/etc/init.d/rpcd restart` there. It also needs LuCI with
HTTPS, and the package `lldpd` for LLDP. Copy the file again after an update of OpenWrt, and also if you have one from
before 2 January 2027: reboots and the state of interfaces need its new rights.

SONiC forgets changes at a restart until you save them there with `write memory`.

!!! note
    The link was tried with the program of UniFi Network 10.6 and with the settings service of OpenWrt, without
    switches, and with an API key only against an imitation. For the others it was tried only against an imitation of their interfaces, and for SNMP
    against the usual Linux program with the tables of an invented switch. Watch the
    first changes on your own equipment.

## Connect a controller

=== "Web interface"

    1. **Network › Network integrations**: **Add controller**. Choose the maker, and enter address and account.
    2. Compare the fingerprint of the certificate and accept it. Before that, the firewall sends no password.
    3. The firewall lists each setting that does not fit. Untick what you want to keep, and choose **Change**.
    4. Commit.

    ![Adding a controller](images/gui/switches/switches+home.png)

    ![Settings that differ](images/gui/switches/_check.png)

=== "Command line"

    ```
    fw# set controller home type unifi address 192.168.1.2 key "the API key"
    fw# exit
    fw> controller scan home
    ```

    Put the fingerprint it shows into `set controller home certificate ...`, scan again, and change
    everything with `*`, or only what you name:

    ```
    fw> controller apply home all
    fw> controller apply home vlan-30 lldp
    ```

    Then commit.

Changes on the switches work at once. Changes on the firewall go into the draft. What you leave out
stays in the list but is not chosen next time. **Check configuration** repeats the check whenever you like.

## What is checked

| Setting | UniFi | Omada | MikroTik | OpenWrt | SONiC | SNMP | Meraki | Nebula |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| VLANs of the firewall exist on the switches | yes | yes | yes | yes | yes | tells you | yes | yes |
| LLDP, so both show what is connected | on by default, not checked | access points | yes | with `lldpd` | if it is turned off | tells you | always on | no |
| Same time server and time zone | yes | time zone by hand | yes | yes | time server only | no | time zone | no |
| Equipment uses the DNS of the firewall | with a fixed address | no | yes | yes | no | no | no | no |
| No second DHCP server | yes | yes | yes | yes | no | no | no | no |
| Only the firewall may hand out addresses | yes | yes | yes | no | yes, in VLANs | no | yes | no |
| No second NAT or gateway | yes | yes | yes | no | no | no | Wi-Fi networks | no |
| VLANs separate ports | always | always | tells you what to do | tells you what to do | always | no | always | always |

DNS and time are offered only if the controller is in a network of the firewall, whose zone may use
these services.

VLANs that only the switches know are listed too, because their traffic does not pass the firewall.

## Create VLANs on the switches

=== "Web interface"

    **Network › Interfaces**: add a VLAN. **Provision on switches** already names your controllers.

    ![A VLAN that is also created on the switches](images/gui/switches/interfaces+cameras.png)

=== "Command line"

    ```
    fw# set interface cameras type vlan parent eth1 vlan-id 30 mode static address 192.168.30.1/24
    fw# set interface cameras controller home
    ```

The firewall creates it when the commit is confirmed. It never deletes a VLAN on a switch, so remove
one there yourself.

## Ports and Wi-Fi networks

=== "Web interface"

    **Network › Network integrations** lists the equipment. **Ports** shows each port, where you can choose the
    VLAN of its devices. The same choice stands next to each Wi-Fi network, except with
    Nebula, whose API does not offer it.

    <!-- pictures: set controller garage type mikrotik address 192.168.1.4 username firewall password secret -->

    ![Controllers, equipment and Wi-Fi networks](images/gui/switches/switches.png)

=== "Command line"

    ```
    fw> show controllers
    fw> controller port home Cupboard 4 30
    fw> controller wifi home Things 20
    ```

These changes work at once and have no commit. OpenWrt undoes a change by itself if the firewall can't reach it
afterwards. Ports that lead to other equipment or to the firewall
can't be changed here, so you can't cut yourself off. The [list of devices and the map](devices.md)
show the switch and port, or the Wi-Fi network, of each device, and the map how
the equipment is connected.

## Enable and disable interfaces, and reboot devices

A linked device can be a switch, an access point, or a router such as one with a 5G modem.

=== "Web interface"

    - **Network › Network integrations › Interfaces** of a device lists its ports and other interfaces, each with a
      switch. The Wi-Fi networks have theirs in the list below.
    - **Reboot** asks once more, and then restarts the device.

    ![The interfaces of a 5G router](images/gui/switches/_interfaces.png)

=== "Command line"

    ```
    fw> show controllers
    fw> controller interface mobile wwan off
    fw> controller interface home "Cupboard Port 4" on
    fw> controller reboot home Cupboard
    ```

Both work at once and have no commit. The device keeps the setting over a restart, except with SONiC and SNMP, where
that depends on the switch.

| | Interfaces on and off | Reboot |
| --- | --- | --- |
| **UniFi Network** | Switch ports and Wi-Fi networks. Not if the console takes the API key only for devices and VLANs | yes |
| **Omada** | Switch ports that are not in a link aggregation, and Wi-Fi networks | yes |
| **MikroTik** | All, also LTE, Wi-Fi, VPN and VLAN interfaces | yes, the user needs the right `reboot` |
| **OpenWrt** | All of the file `network`, such as `wwan`, ports of the bridge, and Wi-Fi networks | yes |
| **SONiC** | Ports | no, its API does not offer it |
| **Meraki** | Ports of switches and gateways, and Wi-Fi networks | yes, once a minute |
| **Nebula** | Switch ports and Wi-Fi networks | yes |
| **Aruba** | no, a port gets its settings from profiles for whole groups | yes |
| **RUCKUS One** | Switch ports | yes |
| **SNMP** | Ports, with a user or community that may write | no, there is no standard for it |

An interface that leads to this firewall or to other equipment, or has the address that the firewall uses for the
device, can't be turned off here. Nobody could turn it on again.

### When something fails, or by time

[Actions](monitoring.md#monitors) do the same for the [watchdog](watchdog.md), monitors and schedules. Here the 5G
router only has a connection while the main line does not work:

=== "Web interface"

    1. **Alerts and automation › Actions**: add an action **Enable an interface of a linked device**, and one with **Disable an interface of a linked device**.
    2. **Alerts and automation › Watchdog**: add a rule that runs the first one, and afterwards the second.

    ![An action that turns on the 5G interface](images/gui/switches/actions+mobile-on.png)

=== "Command line"

    ```
    fw# set controller mobile type openwrt address 192.168.1.5 username root password secret
    fw# set action mobile-on type device-interface-on controller mobile device-interface wwan
    fw# set action mobile-off type device-interface-off controller mobile device-interface wwan
    fw# set action mobile-reboot type device-reboot controller mobile
    fw# set watchdog rule main-line check ping target 1.1.1.1 interface eth0
    fw# set watchdog rule main-line action run-actions run mobile-on afterwards mobile-off
    ```

Turn `wwan` off by hand once. From then on the rule turns it on when the line fails, and off when it is back.

- If the device does not answer, the firewall tries again: for an hour with an interface, for ten minutes with a
  reboot. Then you get a [notification](notifications.md) of the kind `fault`.
- If a newer action wants the opposite meanwhile, only that counts.
- The list shows which schedule, monitor or rule turned an interface on or off. `afterwards` also runs if the firewall
  restarted in between.
- You can always use the switch yourself.

[Quarantine](quarantine.md#block-it-at-the-switch-too) can also block a device at its switch or access point.
