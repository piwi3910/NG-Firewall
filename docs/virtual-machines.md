# Virtual machines

Whole systems such as Ubuntu, Debian or Windows can run on the firewall next to your
[containers](containers.md). Each machine is a device with its own address on a bridge, and the zone of the bridge
decides what it may do:

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** with the type **Bridge** and a fixed address, and put it in a
       zone of its own.
    2. **Apps and modules › Virtual machines**: **Add virtual machine**.

    ![A virtual machine](images/gui/virtual-machines/virtual-machines+debian.png)

=== "Command line"

    ```
    fw# set interface machines type bridge mode static address 192.168.60.1/24
    fw# set zone machines interface machines
    fw# set virtual-machine debian interface machines address auto cpus 2 memory-mb 2048 disk-gb 20
    fw# set virtual-machine debian image https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2
    fw# set virtual-machine debian login admin password "a long password"
    ```

The first machine takes a few minutes, because the firewall first fetches
[KubeVirt](https://kubevirt.io/), which runs the machines on Kubernetes, and then the disk image. The page shows how
far it is. Without virtual machines nothing of KubeVirt is on the firewall, and deleting the last one removes it.

`auto` takes a free address in the network of the bridge. The machine gets it with DHCP, so the system in it
needs no settings. As for containers, the address is noted in the [address plan](address-plan.md), and a bridge
without members keeps the machine apart from your other devices.

## Ready-made systems

The [app catalogue](containers.md#app-catalogue) has Ubuntu, Debian, Fedora, AlmaLinux and Rocky Linux, so you need no
address of an image. It also has Home Assistant OS, and UniFi OS Server, Ubiquiti's newer controller, which only
runs on a whole system.

=== "Web interface"

    **Apps and modules › App catalogue**: choose **Install** at a system, give its user a password or an SSH key,
    choose who may reach it with SSH, and **Add to draft**.

    ![Install Debian](images/gui/virtual-machines/catalog!install-debian.png)

=== "Command line"

    ```
    fw> show app-catalog debian
    fw# app install debian from inside set "PASSWORD=a long password" set MEMORY_MB=4096 set DISK_GB=40
    fw# app install unifi-os firewall-address from inside accept-terms
    fw# commit
    ```

- Installing adds an ordinary virtual machine with its policies to the draft, in the network `apps` unless you choose
  another.
- The systems come from their makers, with the newest updates of that version. Afterwards they update themselves, or you
  do it in them. The firewall does not.
- **UniFi OS Server** installs itself at the first start, which takes about ten minutes, and then opens at port 11443. Its
  virtual machine has Ubuntu in it. It takes 4 GB of memory, which Ubiquiti advises for up to 100 UniFi devices. By
  installing it you agree to Ubiquiti's terms. **UniFi Network**, also in the catalogue, is the older one and needs less
  memory. To move, make a backup there and restore it in the new one.
- **Home Assistant OS** has the add-ons that the smaller app **Home Assistant** lacks. It asks for no user here: open
  port 8123 after some minutes and make one. USB sticks in the firewall do not reach it.

## What the firewall needs

- A processor with hardware virtualization (Intel VT-x, AMD-V, or arm64 with the same), **turned on in its
  BIOS**. Without it the page is not there, and `show capabilities` says why.
- Memory. A machine takes all you give it while it runs, and about 250 MB more. KubeVirt itself and
  [Kubernetes](modules.md) come on top. The firewall keeps 2 GB for itself and refuses machines that
  would take it.
- Room on the drive. A disk takes only what was written to it. The firewall refuses a new one if all
  disks together would not fit once they are full.

## The first start

Images for clouds have no password of their own. The **First user** is made at the first start, with the password and the
SSH keys that you give, and may use `sudo`. This works with every image that has cloud-init, such as those of
Ubuntu, Debian, Fedora, AlmaLinux and Rocky Linux. Under **More settings**, **Setup at the first start** takes a
script or settings for cloud-init, for example to install programs.

The image is used once, when the disk is made. Afterwards the system in the machine updates itself as on
any other computer. An image is qcow2 or raw, also packed with xz or gz. From an address that starts with `http://`, it needs its
SHA-256.

## Install from an ISO file

=== "Web interface"

    Put the address of the ISO file in **Installer**, and leave **Disk image** empty. After the commit, choose **Screen** and install the
    system. Then empty **Installer** and commit.

=== "Command line"

    ```
    fw# set virtual-machine desk interface machines address auto cpus 4 memory-mb 4096 disk-gb 40
    fw# set virtual-machine desk installer https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.2.0-amd64-netinst.iso
    ```

**Windows 11** also needs, under **More settings**: **UEFI with Secure Boot**, the **Security chip**, and **Common, for Windows as it comes**
for disk and network card. We have not tried Windows.

## Use it

=== "Web interface"

    **Screen** shows the screen of the machine, with keyboard and mouse. **Restart** asks the system to
    shut down and start again, or cuts its power.

    ![The page Virtual machines](images/gui/virtual-machines/virtual-machines.png)

=== "Command line"

    ```
    fw> show virtual-machines
    fw> restart virtual-machine debian
    fw> restart virtual-machine debian force
    ```

    The screen is only in the web interface. Use SSH otherwise.

- **Changes** of a machine restart it when you commit them, except those of its first start, which is over.
- **A larger disk** grows at that restart. The images for clouds then make their file system larger by themselves. A
  disk never becomes smaller.
- **Shut down without deleting** turns it off. A system that shuts itself down starts again, like a
  server after a power cut.
- **When the firewall restarts**, it asks all machines to shut down first and waits up to 90 seconds.
- **Deleting** a machine keeps its disks. **Apps and modules › App catalogue** lists them under data that is
  left, and deletes them for good.

## What to know

- A machine has one network card, with IPv4 from the firewall. With an IPv6 network on the bridge it makes its
  own IPv6 address.
- The [backup](configuration.md) holds the settings of a machine, not its disks. The same goes for
  [clusters](cluster.md): the other member starts the machine with disks of its own. Back up what is in the machine from inside it.
- Settings that UEFI keeps, and the keys of the security chip, are gone after a restart.
- Cards and USB devices of the firewall can't be given to a machine.
