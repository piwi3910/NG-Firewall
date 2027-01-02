# Device passthrough

[Containers](containers.md) and [virtual machines](virtual-machines.md) can use USB devices and Bluetooth adapters that
are plugged into the firewall, and containers can share its GPU and have
[virtual functions of its network cards](#network-adapters-with-sr-iov). For example, Home Assistant needs a stick for Zigbee, and
Frigate decodes cameras on the GPU.

=== "Web interface"

    1. **Apps and modules › Device passthrough** shows what is connected. Choose **Add** at the device, and give it a name.

        ![A host device](images/gui/host-devices/host-devices+zigbee.png)

    2. **Apps and modules › Containers**: choose the container, and add the device at **Host devices**.

        ![A container with a device](images/gui/host-devices/containers+home.png)

=== "Command line"

    ```
    fw> show host-devices
    fw# set interface apps type bridge mode static address 192.168.50.1/24
    fw# set zone apps interface apps
    fw# set host-device zigbee device usb:10c4:ea60:0001
    fw# set container home image ghcr.io/home-assistant/home-assistant:2026.12 interface apps address auto volume /config
    fw# set container home host-device zigbee
    fw# commit
    ```

!!! warning
    A container is well separated from the firewall. Each device loosens that a little, because the program talks to a
    driver in the kernel of the firewall, and a fault there could let it out. Only give devices to software that you trust. The
    [security posture](security-check.md) lists who has one.

The container stays unprivileged, and gets this one device and no other. No app of the catalogue and no
[imported project](containers.md#import-docker-compose-kubernetes-and-helm) gets a device by itself: you always choose it.

## Which device it is

The name `usb:10c4:ea60:0001` has the vendor, the product and the serial number. So the firewall finds the stick at any port and
after a restart, whatever Linux calls it then. Many cheap devices have no serial number, or all the same one. If two of them are
connected, the port tells them apart, as in `usb:10c4:ea60@1-2`, and the stick has to stay there.

A USB device belongs to one container or virtual machine at a time. The firewall refuses a second one that is turned on.

## What can be used

| Device | Containers | Virtual machines |
| --- | --- | --- |
| Serial sticks for Zigbee, Z-Wave, Thread, smart meters | yes | yes |
| Cameras, sound, TV and radio receivers, printers, smart cards | yes | yes |
| Google Coral USB | yes | yes |
| Bluetooth adapters on USB | shared, [see below](#bluetooth) | yes, for itself |
| GPUs of AMD and Intel, also those inside the processor | shared, [see below](#gpu) | no |
| GPUs of NVIDIA | no, because Debian has no signed driver for them | no |
| USB drives and network cards | no | yes |
| Keyboards | no, because they can read what you type on the console | yes |

The firewall keeps what it needs itself: drives with its data, its interfaces, its UPS, receivers that it takes the time from, and its
console. They are in the list with the reason:

![Host devices, and what is connected](images/gui/host-devices/host-devices.png)

Linux needs a driver for a device in a container. If there is none, only programs
that talk to USB directly can use it.

Other cards in a slot, and virtual functions of network cards, can't be passed through yet.

## Where a program finds it

A container has the device where the firewall has it, such as `/dev/ttyUSB0`, and under its lasting names in
`/dev/serial/by-id`. Programs that use USB directly find it in `/dev/bus/usb`. If a program insists on another path, add it:

=== "Web interface"

    **Apps and modules › Containers**: choose the container, and fill in **Additional path** at the device.

    ![Another path for a device](images/gui/host-devices/containers=home.png)

=== "Command line"

    ```
    fw# set container home host-device zigbee path /dev/ttyACM0
    fw# commit
    ```

## Unplugging

- **Unplugged:** the container goes on, and its state says that the device is not connected.
- **Plugged in again**, at any port: the container restarts after some seconds and has it again. A Bluetooth adapter needs no restart.
- **Missing at the start:** the container starts without it, and restarts when it comes.

A Coral announces itself as another device once its first program runs, so its container restarts once after each start of the firewall.

## Bluetooth

Bluetooth in Linux does not work inside a container. So BlueZ, the Bluetooth service of Linux, runs on the firewall while a container uses an
adapter, and containers reach it over D-Bus at `/run/dbus`, as Home Assistant expects. Several containers can share an adapter.

=== "Web interface"

    **Apps and modules › Device passthrough**: **Add** at the adapter. Then choose it in each container at **Host devices**.

    ![A Bluetooth adapter](images/gui/host-devices/host-devices+bluetooth.png)

=== "Command line"

    ```
    fw# set host-device bluetooth device bluetooth:0a12:0001
    fw# set container home host-device bluetooth
    fw# commit
    ```

- These containers see every adapter that no virtual machine has, and what the others paired.
- They reach only BlueZ there, and nothing else of the firewall.
- Some adapters need firmware from their maker, mostly those of Intel, MediaTek and Realtek. Without it, `show log` has a message of the kernel
  about it.

## GPU

Several containers can compute on one GPU: decode video, run AI models, or detect objects in the pictures of cameras. Each finds it at
`/dev/dri/renderD128`, a second GPU at `/dev/dri/renderD129`, and GPUs of AMD also have `/dev/kfd` for ROCm.

=== "Web interface"

    **Apps and modules › Device passthrough**: **Add** at the GPU. Then choose it in each container at **Host devices**.

    ![A GPU](images/gui/host-devices/host-devices+gpu.png)

=== "Command line"

    ```
    fw# set host-device gpu device gpu:1002:13c0
    fw# set container frigate image ghcr.io/blakeblackshear/frigate:stable interface apps address auto
    fw# set container frigate host-device gpu
    fw# commit
    ```

- The firewall loads no driver for graphics until a container has a GPU. With one of AMD it then has to
  **restart once**, which Device passthrough tells you.
- Once the driver runs, it also draws the console of the firewall. That ends with the first restart after no container has a GPU.
- A GPU inside the processor uses memory of the firewall, at most a quarter of it.
- Containers can't change what is on the screens, and can't use them.
- There is no limit per container. One that is busy on the GPU slows down the others.
- The container needs the libraries for the GPU, which images for Intel (VAAPI, OpenVINO) or AMD (VAAPI, ROCm) have.

## Network adapters with SR-IOV

A network card with SR-IOV can make virtual functions: parts of the card that look like cards of their own. A container with one
sends its packets straight to the card and the switch, without the bridge and the software networking of the firewall. That is for
programs that need the highest throughput or the lowest latency.

!!! warning
    This traffic **bypasses the firewall**: no policy, inspection or log sees it. That can be just what you want. The list of
    containers, `show containers` and the [security posture](security-check.md) name every container that has one, and no app of the
    catalogue and no imported project gets one by itself.

=== "Web interface"

    1. **Network › Interfaces**: edit the port, open the tab **Hardware** and set **Virtual functions (SR-IOV)**.

        ![Virtual functions of a port](images/gui/host-devices/interfaces=eth3--tab-hardware.png)

    2. **Apps and modules › Containers**: choose the container, open **More settings** and add one at **Network adapters with SR-IOV**.

        ![A container with an adapter of its own](images/gui/host-devices/containers=media.png)

=== "Command line"

    ```
    fw# set interface eth3 virtual-functions 4
    fw# set container media image docker.io/library/nginx:1.29 interface apps address auto
    fw# set container media virtual-function lan interface eth3 vlan 10 address 192.168.10.20/24
    fw# commit
    ```

The container keeps its adapter `eth0` on the bridge, and has `lan` besides:

- **VLAN:** the card itself adds and takes off the tag, so the container can't leave its VLAN. Without one it is in the untagged network
  of the port. The zone of that VLAN still decides what the container may reach in other networks through the firewall.
- **Default gateway:** empty keeps the firewall as the way to other networks, through `eth0`. With a gateway, all traffic of the container
  leaves on this adapter.
- **Hardware address:** it stays the same after a restart, and the card drops packets with another one.
- **Address:** the container has no DHCP client, so it needs a static address, or IPv6 with router advertisements.

What to know:

- `show hardware ports` lists `sriov` for a port that has virtual functions. Cards such as Intel X710, X550, E810 and I350 can make them, I225,
  I226 and those of Realtek can't. Some computers have to allow SR-IOV in the BIOS.
- Changing the number resets the card. **The link goes down for some seconds**, and the containers with a virtual function of this port restart.
- The port has to be on, because its virtual functions use its link.
- If the port is a member of a bridge, a container on that bridge may not be reached from a virtual function of the same port, because
  the card does not know it is there.

## Virtual machines

A machine gets the whole device, and its system needs the driver. Small cloud images such as Debian's `genericcloud` have no
drivers for USB at all, Debian in the app catalogue has them. Other systems may need a package with more drivers, such as
`linux-modules-extra` of Ubuntu:

=== "Web interface"

    **Apps and modules › Virtual machines**: choose the machine, and the device at **Host devices**.

    ![A machine with a device](images/gui/host-devices/virtual-machines+lab.png)

=== "Command line"

    ```
    fw# set host-device meter device usb:0403:6001:A50285BI
    fw# set virtual-machine lab interface apps address auto cpus 2 memory-mb 2048 disk-gb 20
    fw# set virtual-machine lab image https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2
    fw# set virtual-machine lab host-device meter
    fw# commit
    ```

A machine is not restarted when a device comes back, because that would be like pulling its power. Its state then asks you to restart it.
