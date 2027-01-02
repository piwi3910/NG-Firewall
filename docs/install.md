# Install

This takes about ten minutes on an ordinary PC. The installer needs no internet.

!!! warning "Early version"
    Kuvryn Guard is tested on virtual machines. On real hardware it is new, and few machines
    have been tried. Keep the router you have now at hand, so you can put it back.

## What you need

- A PC with an Intel, AMD or 64-bit ARM processor and UEFI. On Intel and AMD, BIOS works as well.
- Two network ports. One is enough together with a switch that knows VLANs.
- 2 GB of memory, or 4 GB for intrusion prevention, DNS filtering or containers.
- A disk of 16 GB or more. **Everything on it is erased.**
- Optionally a second drive of the same size, so that the firewall survives when one fails.
- A USB stick, and a screen and keyboard for the installation. A serial console works too.

A Raspberry Pi and similar boards use a [disk image](boards.md) instead.

## 1. Get the ISO

[Releases](https://github.com/azrtydxb/Kuvryn-Guard/releases) have the ISO for `amd64`
(Intel and AMD) and `arm64`. Not every release has one: take the newest that does, which the files under
**Assets** show. After the installation, [update](updates.md) to the newest version. ISOs up to 0.2.12 are called
`ng-firewall-…`, the earlier name.

For something newer than that, take a build:

1. Sign in to GitHub and open the
   [builds of main](https://github.com/azrtydxb/Kuvryn-Guard/actions/workflows/build.yml?query=branch%3Amain).
2. Open the newest one in which the job `iso (amd64, …)` has a green mark.
3. Download the file that ends in `-amd64.iso` at the bottom, under Artifacts. If your browser
   gives you a zip, unpack it first. GitHub deletes builds after 14 days.

The page shows the SHA-256 of the file under Digest. Compare it with `sha256sum FILE`, or
`shasum -a 256 FILE` on a Mac.

!!! note "Updates only work with builds that share a key"
    A firewall accepts updates signed with the key that its ISO was built with. Releases always
    use the permanent key. Builds of `main` use it only if they were made after the repository
    got the secret `UPDATE_KEY`. A firewall from an earlier build works, but has to be
    installed again to get a newer version. See [Updates](updates.md).

## 2. Write it to a USB stick

Use balenaEtcher, Raspberry Pi Imager or Rufus (in Rufus choose "DD image"), or on Linux:

```
sudo dd if=kuvryn-guard-VERSION-amd64.iso of=/dev/sdX bs=4M conv=fsync status=progress
```

`/dev/sdX` is the stick, which `lsblk` shows. `dd` overwrites whatever you name there. On a Mac
`diskutil list external` shows the stick, such as `disk4`. With its number instead of `N`:

```
diskutil unmountDisk /dev/diskN
sudo dd if=kuvryn-guard-VERSION-amd64.iso of=/dev/rdiskN bs=4m
```

A Mac then says that it can't read the disk. Choose **Eject**.

## 3. Install

1. Start the machine from the stick. Most show a menu of devices with F12, F11 or F8.
2. Choose **Install Kuvryn Guard**. For a serial console, choose the entry for that.
3. Choose the layout of your keyboard. The installed firewall uses it too, and
   `set system keyboard be` or the page System changes it later.
4. Type a password for `root`. It is for emergencies at the machine itself.
5. Choose the disk, and confirm that it may be erased.
6. With more than one drive, the installer asks near the end whether to [mirror](drives.md) the
   firewall on a second one. You can also do that later.
7. The machine restarts by itself. Take the stick out.

The network is not used during the installation, so the cables can wait.

Secure Boot can stay on.

If you leave the stick in, or start from it again later, its menu finds the installed firewall and
starts it after 10 seconds. To install again, choose **Install Kuvryn Guard** before that. On a
machine that starts with BIOS instead of UEFI, the menu always offers the installation.

## 4. Connect

The ports are sorted by the name Linux gives them, such as `enp1s0`, `enp2s0`:

| Port | Use |
| --- | --- |
| First | Internet, zone `outside`. Gets its address with DHCP |
| Second | Your network, zone `inside`. Address 192.168.1.1, and hands out 192.168.1.100 to 192.168.1.249 |
| Others | Unused until you set them up |

With one port, that port is the inside and gets its address with DHCP from your present router.

Connect a computer to the second port. If it gets no address, try the other ports: the printed
numbers often do not follow the names. The login screen shows the address of the web interface.

!!! warning "When your present network is 192.168.1.x too"
    Behind an existing router that uses 192.168.1.x on its inside, both sides would have the
    same network. Leave the first port unplugged, [change the inside network](home-network.md#change-the-inside-network)
    and connect the first port after that. The dashboards warn when both sides have the same network.

## 5. First sign-in

1. Open `https://192.168.1.1:4443`. The browser warns, because the firewall made its certificate
   itself. Go on anyway.
2. Type the **setup code** from the login screen of the firewall, and choose a password of at
   least 10 characters for `admin`.
   ![The first sign-in](images/gui/install/_setup.png)

3. The dashboard **Status** appears. Devices on the inside can use the internet now, if the first port gets
   an address from the provider or your present router.

   ![The dashboard after the first sign-in](images/gui/install/overview.png)

Settings are on the pages of the menu, on the left. [Dashboards and finding your way](dashboards.md) says how to arrange the first page. Ctrl K, or ⌘ K on a Mac, finds pages, objects and devices by name. A change goes into a draft first, and applies when you choose
[**Review and commit**](configuration.md) at the top.

The command line is there too: `ssh admin@192.168.1.1`, or sign in as `admin` at the machine. SSH takes `root` only with a key.

## 6. Before you rely on it

1. Turn on a second factor: **Your account**, the name at the bottom of the menu, has it. Scan the QR code
   with an authenticator app and type the code it shows.

    ![Second factor](images/gui/install/account~multi-factor-authentication-mfa.png)

2. Set up [your internet line, VLANs and the rest](home-network.md).
3. Set the time zone under **System › System**, which schedules use.

    ![The settings of the firewall](images/gui/install/system~firewall.png)

4. Make a [copy of the configuration](configuration.md#make-a-copy).

Before you unplug it, shut it down on the page System or with `shut-down now`. `restart now` restarts it.

If something does not work, see [When something is wrong](troubleshooting.md).

## Port of the web interface and API

The web interface and the API answer on TCP port 4443 in the zones with the access `https`, and the API alone in those with `api`, so that ports 80 and 443
are free for [published services](published-services.md), the [SSL VPN portal](ssl-vpn.md) and
[OpenVPN](vpn.md). As long as nothing else uses port 443 in such a zone, it redirects to port 4443, so
`https://192.168.1.1` works too.

=== "Web interface"

    1. **System › System**: type another port in **HTTPS port of the web interface and API**.
    2. Commit. The page goes to the new port, and you confirm the commit there.

=== "Command line"

    ```
    fw# set system web-port 8444
    ```

- Policies to the zone `firewall` that allow or refuse TCP port 443 also count for this port.
- A commit refuses a port forward, a published service or a VPN that would take this port.
- **API clients** use the address with the port, such as `https://192.168.1.1:4443/api/v1`. Requests with an API key are also
  answered on port 443, so clients from before keep working until you publish something there. Change their address before
  you do.
- **Firewalls installed before this port existed** move to 4443 with the update. If port 4443 is in use for something
  else there, the web interface stays on 443 until you choose another port.

## On an existing Debian

The packages also install on Debian 13. This hands the whole network of the machine to the
firewall, and updates with two partitions are not available, so it is meant for trying things out:

```
apt install ./kvguard_*_amd64.deb
/usr/lib/kvguard/take-over --yes
reboot
```
