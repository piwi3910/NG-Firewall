# Switches and Wi-Fi

Connect the firewall to the controller of your switches and access points. It then knows at which
port or Wi-Fi network each device is, creates new VLANs there, and checks that both fit together.

| | Address | Sign in with |
| --- | --- | --- |
| **UniFi Network** | The console, or your own server with port 8443 | A local account, or an API key |
| **TP-Link Omada** 6 | The controller, usually port 8043 | An API key, or the client ID and secret of an application with client mode |
| **MikroTik** with RouterOS 7 | Each switch by itself | A user of the switch that may use the REST API. It needs the service `www-ssl` |
| **OpenWrt** 21.02 or newer | Each device by itself | The user root, with the file below |
| **SONiC** with its management framework, such as Enterprise SONiC of Dell | Each switch by itself | A user with the role admin |

The firewall must reach that address, and the account needs the right to change settings.

OpenWrt needs a file that says what the firewall may do. Copy [ng-firewall.json](files/ng-firewall.json) to
`/usr/share/rpcd/acl.d/` on the device, and run `/etc/init.d/rpcd restart` there. It also needs LuCI with
HTTPS, and the package `lldpd` for LLDP. After an update of OpenWrt, copy the file again.

SONiC forgets changes at a restart until you save them there with `write memory`.

!!! note
    The link was tried with the program of UniFi Network 10.6 and with the settings service of OpenWrt, without
    switches. For Omada, MikroTik and SONiC it was tried only against an imitation of their interfaces. Watch the
    first changes on your own equipment.

## Connect a controller

=== "Web interface"

    1. **Network › Switches and Wi-Fi**: **Add controller**. Choose the maker, and enter address and account.
    2. Compare the fingerprint of the certificate and accept it. Before that, the firewall sends no password.
    3. The firewall lists each setting that does not fit. Untick what you want to keep, and choose **Change**.
    4. Commit.

    ![Adding a controller](images/gui/switches/switches+home.png)

    ![Settings that differ](images/gui/switches/_check.png)

=== "Command line"

    ```
    fw# set controller home type unifi address 192.168.1.2:8443 username firewall password "a long one"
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

| Setting | UniFi | Omada | MikroTik | OpenWrt | SONiC |
| --- | --- | --- | --- | --- | --- |
| VLANs of the firewall exist on the switches | yes | yes | yes | yes | yes |
| LLDP, so both show what is connected | on by default, not checked | access points | yes | with `lldpd` | if it is turned off |
| Same time server and time zone | yes | time zone by hand | yes | yes | time server only |
| Equipment uses the DNS of the firewall | with a fixed address | no | yes | yes | no |
| No second DHCP server | yes | yes | yes | yes | no |
| Only the firewall may hand out addresses | yes | yes | yes | no | yes, in VLANs |
| No second NAT or gateway | yes | yes | yes | no | no |
| VLANs separate ports | always | always | tells you what to do | tells you what to do | always |

DNS and time are offered only if the controller is in a network of the firewall, whose zone may use
these services. With an API key alone, UniFi lets the firewall read and create VLANs, but not change
other settings, ports or Wi-Fi networks. The check says so.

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

    **Network › Switches and Wi-Fi** lists the equipment. **Ports** shows each port, where you can choose the
    VLAN of its devices. The same choice stands next to each Wi-Fi network.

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
show the switch and port, or the Wi-Fi network, of each device.
