# Devices and the network map

The firewall finds the devices on your inside networks by itself. It shows what each one is, who
made it and where its traffic goes, and you can use every device in policies.

## See your network

=== "Web interface"

    **Network map** shows your internet lines, your networks and the devices on them. Dots run along the
    lines where there is traffic, faster where there is more. Choose a device to follow it: the map keeps
    only the way of its traffic, and the panel beside it lists the apps and destinations, with
    the policy that allowed each.

    ![The network map](images/gui/devices/map.png)

    ![Following the traffic of a television](images/gui/devices/_follow.png)

=== "Command line"

    ```
    fw> show devices
    fw> show devices all
    fw> show device-traffic 192.168.1.31
    ```

    `all` also lists devices that are away. A device can be named by its name, IP address or hardware address.

**Users and devices › Devices** lists the same devices, with filters for zone, kind and operating system.

![The devices on the network](images/gui/devices/devices~on-your-network.png)

The numbers are about traffic that passes the firewall. What two devices on the same network send each
other goes through your switch or access point, so the firewall does not see it.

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

    **Users and devices › Devices**: the pencil next to the device, or **Correct what it is** on the map. Choose the first entry of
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
