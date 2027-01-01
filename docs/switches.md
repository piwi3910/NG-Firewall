# Network integrations

Link the firewall to switches and access points of other makers, or to their controller. It then knows at which
port or Wi-Fi network each device is, creates new VLANs there, and checks that both fit together.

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

Aruba, RUCKUS One and switches with SNMP are only read: which device is where, and with SNMP also ports and
VLANs. The firewall changes nothing there and tells you what to check by hand. The community of SNMP version 2c
crosses the network unencrypted, so prefer version 3.

The services in the cloud are asked every two minutes, and tell of a new device some minutes later than a switch
in your network. NETGEAR Insight has no API, so use SNMP for its switches.

OpenWrt needs a file that says what the firewall may do. Copy [kuvryn-guard.json](files/kuvryn-guard.json) to
`/usr/share/rpcd/acl.d/` on the device, and run `/etc/init.d/rpcd restart` there. It also needs LuCI with
HTTPS, and the package `lldpd` for LLDP. After an update of OpenWrt, copy the file again.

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
stays in the list but is not chosen next time. **Check settings** repeats the check whenever you like.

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

    **Network › Interfaces**: add a VLAN. **Also create it on these switches** already names your controllers.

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

[Quarantine](quarantine.md#block-it-at-the-switch-too) can also block a device at its switch or access point.
