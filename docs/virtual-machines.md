# Virtual machines

Whole systems such as Ubuntu, Debian or Windows can run on the firewall next to your
[containers](containers.md). Each machine is a device in the network you choose, such as the one of your own devices.
It has a whole address of its own there: every port is that of the machine, and the firewall forwards and translates
nothing. The zone of the network decides what it may do:

=== "Web interface"

    **Apps and modules › Virtual machines**: **Add virtual machine**. Choose the **Network** and the **Address**.

    ![A virtual machine](images/gui/virtual-machines/virtual-machines+debian.png)

=== "Command line"

    ```
    fw# set virtual-machine debian interface eth1 address 192.168.1.14 cpus 2 memory-mb 2048 disk-gb 20
    fw# set virtual-machine debian image https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2
    fw# set virtual-machine debian login admin password "a long password"
    ```

The first machine takes a few minutes, because the firewall first fetches
[KubeVirt](https://kubevirt.io/), which runs the machines on Kubernetes, and then the disk image. The page shows how
far it is. When DNS or the server of the image does not answer, the download tries again by itself, and **Restart** makes it
try at once. Without virtual machines nothing of KubeVirt is on the firewall, and deleting the last one removes it.

## Network and address

- **Network** is any port, VLAN, bond or bridge of the firewall with an IPv4 network. The machine joins it like one more
  device on the cable. Devices there reach it directly, without a policy, and find it with a search (broadcast).
- **Address** `auto` takes a free one. Choose your own outside the range of the DHCP server. The machine gets it with DHCP, so
  the system in it needs no settings. The address is noted in [IPAM](address-plan.md) if the plan knows the network.
- Where a router gives the firewall its address, only you know which are free: enter one that the router gives to
  nobody else. Gateway and DNS are then those that the router names.
- **To keep a machine apart** from your other devices, add an interface with the type **Bridge**, a fixed address and no members, put
  it in a zone of its own, and choose it as the network. Policies then decide who reaches the machine, also from other machines and containers there.
- A Wi-Fi network that the firewall itself joins as a client can't hold machines, unless it uses four addresses.

**Change the network or the address** at any time. The machine restarts at the commit and keeps its disks. IPAM, address objects
and policies for the machine follow:

=== "Web interface"

    **Apps and modules › Virtual machines**: choose the machine, and another **Network** or **Address**.

    ![Another address for a machine](images/gui/virtual-machines/virtual-machines=debian.png)

=== "Command line"

    ```
    fw# set virtual-machine debian address 192.168.1.15
    fw# commit
    ```

### Routers and clusters in a machine

The firewall drops what a machine sends from another address than its own, so it can't pose as another device. A virtual router, a VPN
gateway, or a cluster with addresses of its own (MetalLB, VRRP) needs more. Allow it only for a system that you trust: it can then
take over the address of any device in its network. The [security check](security-check.md) lists such machines.

=== "Web interface"

    **Apps and modules › Virtual machines**: open the machine, and turn on **More settings › Allow other source addresses**.

=== "Command line"

    ```
    fw# set virtual-machine debian other-addresses
    ```

Also then, a machine can't be a DHCP server or an IPv6 router for its network.

## Ready-made systems

The [app catalogue](containers.md#app-catalogue) has Ubuntu, Debian, Fedora, AlmaLinux and Rocky Linux, so you need no
address of an image. It also has Home Assistant OS, and UniFi OS Server, Ubiquiti's current controller, which only
runs on a whole system.

=== "Web interface"

    **Apps and modules › App catalogue**: choose **Install** at a system, give its user a password or an SSH key,
    choose its **Network** and **Address**, and **Add to draft**.

    ![Install Debian](images/gui/virtual-machines/catalog!install-debian.png)

=== "Command line"

    ```
    fw> show app-catalog debian
    fw# app install debian interface eth1 set "PASSWORD=a long password" set MEMORY_MB=4096 set DISK_GB=40
    fw# app install unifi-os interface eth1 address 192.168.1.16 accept-terms
    fw# commit
    ```

- Installing adds an ordinary virtual machine to the draft. On the command line it is in the network `apps` unless you name an
  interface. **Allowed source zones** adds policies for zones other than that of its network.
- The systems come from their makers, with the newest updates of that version. Afterwards they update themselves, or you
  do it in them. The firewall does not.
- **UniFi OS Server** installs itself at the first start, which takes a few minutes, and then opens at
  `https://` and its address, as a UniFi console does. Port 11443, which Ubiquiti gives the server, works as well. Its
  virtual machine has Ubuntu in it. Put it into the network of your UniFi devices, so that they find it. It takes 4 GB of memory, which Ubiquiti advises for up to 100 UniFi devices. By
  installing it you agree to Ubiquiti's terms. **UniFi Network (legacy)**, also in the catalogue, is the older one and stays
  at version 10.6. To move, make a backup there and restore it in the new one.
- **Home Assistant OS** has the add-ons that the smaller app **Home Assistant** lacks. It asks for no user here: open
  port 8123 after some minutes and make one. It can have [USB sticks of the firewall](host-devices.md#virtual-machines).

## What the firewall needs

- A processor with hardware virtualization (Intel VT-x, AMD-V, or arm64 with the same), **turned on in its
  BIOS**. Without it the page is not there, and `show capabilities` says why.
- Memory. A machine takes all you give it while it runs, and about 250 MB more. KubeVirt itself and
  [Kubernetes](modules.md) come on top. The firewall keeps 2 GB for itself and refuses machines that
  would take it.
- Room on the drive. A disk takes only what was written to it. The firewall refuses a new one if all
  disks together would not fit once they are full.

## The first start

Images for clouds have no password of their own. The **Initial user (cloud-init)** is made at the first start, with the password and the
SSH keys that you give, and may use `sudo`. This works with every image that has cloud-init, such as those of
Ubuntu, Debian, Fedora, AlmaLinux and Rocky Linux. Under **More settings**, **Cloud-init user data** takes a
script or settings for cloud-init, for example to install programs.

The image is used once, when the disk is made. Afterwards the system in the machine updates itself as on
any other computer. An image is qcow2 or raw, also packed with xz or gz. From an address that starts with `http://`, it needs its
SHA-256.

## Install from an ISO file

=== "Web interface"

    Put the address of the ISO file in **Installer ISO**, and leave **Disk image** empty. After the commit, choose **Console** and install the
    system. Then empty **Installer ISO** and commit.

    ![A machine that starts from an ISO file](images/gui/virtual-machines/virtual-machines+desk.png)

=== "Command line"

    ```
    fw# set virtual-machine desk interface eth1 address auto cpus 4 memory-mb 4096 disk-gb 40
    fw# set virtual-machine desk installer https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.2.0-amd64-netinst.iso
    ```

**Windows 11** also needs, under **More settings**: **UEFI with Secure Boot**, the **Security chip**, and **SATA and e1000e (emulated)**
for disk and network card. We have not tried Windows.

## Use it

=== "Web interface"

    **Console** shows the screen of the machine, with keyboard and mouse. **Restart** asks the system to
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
- **Powered off** turns it off. A system that shuts itself down starts again, like a
  server after a power cut.
- **When the firewall restarts**, it asks all machines to shut down first and waits up to 90 seconds.
- **A disk on a NAS** has a `profile`. See [Storage profiles](storage.md#add-a-disk).
- **A disk that you take out** of a machine stays as an orphaned volume, until you delete it there.

## Delete one

Deleting a machine also deletes the policies, addresses, objects and services that are only there for it, also those that
you made yourself. What serves something else as well stays. Nothing is gone before the commit.

<!-- pictures: set zone guests interface eth2; set address debian value 192.168.1.15; set policy guests-to-debian from guests to inside destination debian service ssh action allow -->

=== "Web interface"

    Choose the bin next to the machine. The page lists what goes with it, and deletes it when you agree. The same goes for
    [containers](containers.md) and in the app catalogue.

    ![What goes with a virtual machine](images/gui/virtual-machines/virtual-machines!delete-debian.png)

=== "Command line"

    The list comes after the command, with the size of its data. `discard` brings everything back.

    ```
    fw# delete virtual-machine desk
    fw# app delete-data desk
    fw# commit
    fw# confirm
    ```

    Without `app delete-data`, the disks stay. `app keep-data desk` keeps them after all, until the commit is confirmed.

### Its disks and volumes

- The web interface asks what to do with them, and says how large they are. **Delete permanently** is chosen at first.
  A disk has the size that the machine sees, and uses only what was written to it.
- They are deleted once the commit is confirmed. If it is rolled back, by you or by itself, nothing is lost.
- After that, an earlier version of the configuration brings back the settings but not the data. Backups at
  a [destination](vm-backup.md) stay, and can restore it.
- Downloaded images that no container or machine uses any more, and KubeVirt after the last machine, are deleted once the commit is
  confirmed. An earlier version downloads them again.
- The log says what was deleted and how much space that freed, under **Containers** or with `show log system`.
- In a [cluster](cluster.md), the other member deletes its own copy when it gets the configuration.
- A certificate that you made for an app stays, because others can use it.

### Orphaned volumes

What was deleted without its data is listed with its size, also from before:

=== "Web interface"

    **Orphaned volumes** stands on the pages **Apps and modules › App catalogue**, **Virtual machines** and **Containers**, as long as there are
    any. The bin deletes one for good, at once and without a commit.

    ![Orphaned volumes](images/gui/virtual-machines/virtual-machines~orphaned-volumes.png)

=== "Command line"

    ```
    fw> show container-data
    fw> clear container-data desk
    ```

    `desk/disk:data` stands for a single disk that was taken out of a machine, and `wiki/companion:db` for the data of a
    companion.

What the running configuration, the draft or a commit that waits for confirmation still needs cannot be deleted there.

## Disks, checksums and TPM

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `disk <name> size-gb` | Size of one more disk, 20 GB unless set. It can grow later, but not shrink |
| `image-sha256` | SHA-256 of the file at `image`. The firewall refuses another file |
| `installer-sha256` | The same for the file at `installer` |
| `tpm` | A TPM 2.0, which Windows 11 asks for. It forgets its keys when the machine restarts, so do not encrypt a disk with it |

## What to know

- A machine has one network card, with IPv4 from the firewall. With IPv6 in its network it makes its
  own IPv6 address.
- [VM and pod backup](vm-backup.md) stores machines with their disks elsewhere. The copies of the
  [configuration](configuration.md) only hold their settings.
- In a [cluster](cluster.md), the other member starts the machine with disks of its own.
- Settings that UEFI keeps, and the keys of the security chip, are gone after a restart.
- A machine can have [USB devices of the firewall](host-devices.md#virtual-machines), but not its PCI cards.
