# Devices and the network map

The firewall finds the devices on your inside networks by itself. It shows what each one is, who
made it and where its traffic goes, and you can use every device in policies.

## See your network

=== "Web interface"

    **Network map** shows your internet lines, the ports of the firewall, the switches and access points behind
    them, and the devices at each. The number on a line is the port of the switch it comes from, and a line of
    dashes goes over the air or is not certain. The plus on a switch, access point or port shows the devices that
    are connected there, and the minus hides them again. **Show all devices** does it for all at once.
    **By subnet** sorts the same devices by network instead.

    Drag the map with the mouse or a finger to move around, from anywhere, also from a device. The mouse wheel and
    a pinch zoom, and two fingers on a trackpad move the map. The buttons in its corner zoom too, and the last one
    shows the whole map. With the keyboard, use the arrow keys, `+`, `-` and `0` after you select the map with Tab.

    Dots run along the
    lines where there is traffic, faster where there is more. Choose a device to follow it: the map keeps
    only the way of its traffic, and the panel beside it lists the apps and destinations, with
    the policy that allowed each.

    ![The network map](images/gui/devices/_map.png)

    ![Following the traffic of a television](images/gui/devices/_follow.png)

=== "Command line"

    ```
    fw> show map
    fw> show devices
    fw> show devices all
    fw> show device-traffic 192.168.1.31
    ```

    `show map` prints the switches and access points, and how they are connected. `all` also lists devices that are away. A device can be named by its name, IP address or hardware address.

**Users and devices › Devices** lists the same devices, with filters for zone, kind and operating system.

![The devices on the network](images/gui/devices/devices~device-inventory.png)

The numbers are about traffic that passes the firewall. What two devices on the same network send each
other goes through your switch or access point, so the firewall does not see it.

## Complete the map

The map starts at the firewall, and puts together everything that tells it how things are connected:

- **Linked equipment.** [Link your switches and access points](switches.md), such as UniFi or MikroTik. They tell
  which device is at which port or Wi-Fi network, and how they are connected to each other.
- **LLDP.** With it, equipment tells its neighbours who it is. It is off at first. The map says at which ports, and
  **Turn on LLDP** below it turns it on with the next commit. Switches that are not linked then appear too.

=== "Web interface"

    **Traffic and logs › Network map**: **Turn on LLDP**, then **Review and commit**.

=== "Command line"

    ```
    fw# set interface eth1 lldp
    fw# commit
    fw> show map
    ```

| What tells it | Links between switches | Port of each device | Wi-Fi network |
| --- | --- | --- | --- |
| UniFi | yes, also over the air | yes | yes |
| UniFi, older with only an API key | yes, without ports | only the switch | no |
| Omada | yes | yes | yes |
| MikroTik, SONiC, SNMP | with LLDP, or from the devices at their ports | yes | MikroTik |
| Meraki | with LLDP | yes | yes |
| OpenWrt, Nebula, Aruba Central, RUCKUS One | from the devices at their ports, where they tell | where they tell | yes |
| Only LLDP | to the port of the firewall or of a linked switch | no | no |

Without any of these, a device is at the port that leads to its network. Equipment that nobody can place stands
under **Location unknown**.

While you try the firewall out behind another router, its port leads to the internet and to your devices at once.
The map then shows that network in both places. It looks for devices there only if the address is a
private one and the zone may manage the firewall, so it never searches the network of a provider.

## Add a device to an object

=== "Web interface"

    **Users and devices › Devices**: **Add to object** next to the device, or the same button on the map. Give the
    device a name, and choose an address object or make one. Then name that object in a policy.

    ![Adding a device to an object](images/gui/devices/_add-to-object.png)

=== "Command line"

    ```
    fw# set device television mac 02:00:00:00:00:31
    fw# set address tvs type device device television
    fw# set policy tv-blocked from inside to outside source tvs action reject
    ```

Phones make up a hardware address for each network, and some change it from time to time. Turn that
off in the Wi-Fi settings of the phone, for this network, if a policy names the phone.

## All devices of a kind in a policy

An object can hold every device of a kind, or with an operating system. It fills itself, also with
devices that join later. A device must fit both when you choose kinds and systems.

=== "Web interface"

    1. **Policies and objects › Address objects**: **Add** next to **Devices**. Choose **Phone** as the kind and **Android** as the system.
    2. **Policies and objects › Policies**: choose the object as the source.

    ![An object with all Android phones](images/gui/devices/addresses+android-phones.png)

    ![A policy for all Android phones](images/gui/devices/policies+no-android.png)

=== "Command line"

    ```
    fw# set address android-phones type device kind phone system android
    fw# set policy no-android from inside to outside source android-phones action reject
    ```

Use this to block or limit, and name single devices to allow something. A device can pretend to be
another kind, and until the firewall recognises it, it is in no such object. A new device is
recognised when it asks for an address, mostly before it sends anything else. The rules decide about new
connections, so one that was open before goes on.

## Correct what a device is

The firewall goes by how a device asks for its address (DHCP), what it says about itself, its name and the
maker of its network card. That can be wrong, or not enough. What you choose wins, on the map and in every
object.

=== "Web interface"

    **Users and devices › Devices**: the pencil next to the device, or **Edit** on the map. Choose the first entry of
    each menu to go back to what the firewall finds out.

    ![The kind of a named device](images/gui/devices/devices+kitchen-screen.png)

=== "Command line"

    ```
    fw# set device kitchen-screen mac 02:00:00:00:00:44 kind tablet system android
    ```

An Android phone or iPhone that tells neither its model nor a name counts as a phone, so a tablet can be
listed as one. A device with a fixed address never asks for one, so it is recognised by the other signs only.

## Static and dynamic objects

You type the contents of a static object. A dynamic one fills itself: from device detection, DNS names,
lists on the web, the networks of a zone, or the [Kubernetes operator](kubernetes.md). You only say what it follows, and nobody
edits its contents by hand. The list of address objects marks each as static or dynamic. The number of
entries opens the contents and tells where they come from. `show objects android-phones` does the same.

## How the firewall looks

It notices every device that uses the firewall, searches networks of up to 1024 addresses every 15
minutes, and asks each device for its name (mDNS, UPnP and NetBIOS). Nothing leaves your network. Devices
that were away for 30 days are forgotten.

=== "Web interface"

    **Users and devices › Devices › Detection settings**

    ![Settings for finding devices](images/gui/devices/devices!detection-settings.png)

=== "Command line"

    ```
    fw# set device-detection report
    fw# set device-detection forget-days 60
    ```

- **Only notice devices** (`listen-only`) sends nothing: no search and no questions.
- **Report devices** (`report`) tells about each device that was never seen before, in the log and with
  [alerts](monitoring.md) about the event `device`.
- **Do not look** (`disabled`) turns it off and forgets all devices. Objects by kind need it on.

## Search the network

```
fw> find devices
fw> find address 192.168.1.77
```

`find devices` looks for devices now, instead of in a while. `find address` asks the network who uses an address, also
when that device never talked to the firewall.
