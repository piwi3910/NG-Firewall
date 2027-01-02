# Storage profiles

Containers, apps and virtual machines keep their data on the firewall. A storage profile puts a disk on a NAS or
another storage system instead, such as the downloads of a download manager. Set up the profile once, and
select it wherever you add a disk.

## Which type

| Type | What has to exist there | Good for |
| --- | --- | --- |
| NFS, SMB | A share. All disks of the profile are folders in it | Large files: downloads, films, recordings |
| iSCSI, NVMe over TCP | An empty LUN or namespace, only for this firewall | Databases and virtual machines |
| TrueNAS | Nothing but a dataset. The firewall creates a dataset or zvol for each disk | All of it, by the protocol that you choose |

NFS, SMB, iSCSI and NVMe over TCP work with any storage system that has them, such as Synology, QNAP, Unraid, TrueNAS or a
Linux server.

## Add a profile

=== "Web interface"

    1. **Apps and modules › Storage profiles**: **Add storage profile**. Choose the type, and enter the server and the share.
    2. **Test connection** connects and disconnects again. It changes nothing on the storage system.
    3. Commit.

    ![A storage profile](images/gui/storage/storage+nas.png)

    The page shows whether each storage system is connected, how much space is free, and the disks on it.

    ![The page Storage profiles](images/gui/storage/storage.png)

=== "Command line"

    ```
    fw# set storage-profile nas type nfs server 192.168.1.20 share /volume1/apps
    fw# commit
    fw> test storage-profile nas
    fw> show storage
    ```

The firewall connects by itself. That traffic does not pass the policies for the containers, and a container cannot reach the
storage system because of it.

### NFS

```
fw# set storage-profile nas type nfs server 192.168.1.20 share /volume1/apps
```

Allow the address of the firewall in the export, with `no_root_squash` (on TrueNAS **Maproot User** `root`, on Synology
**No mapping**). Programs in containers run as several users, and only root can give each its files. With NFS 4, which is the
default, only TCP port 2049 has to be open. `nfs-version 3` is for systems without it.

### SMB

```
fw# set storage-profile films type smb server 192.168.1.20 share media username firewall password "password on the nas"
```

The connection is encrypted, which needs SMB 3. In a domain, the user is `DOMAIN\user`. All files belong to that user on
the storage system.

### iSCSI

```
fw# set storage-profile san type iscsi server 192.168.1.20 target iqn.2005-10.org.freenas.ctl:apps
fw# set storage-profile san username firewall password "secret for chap"
```

- The dialog of the profile and `show storage` tell the **initiator name** of the firewall after the first commit. Allow it at the target.
- Give the LUN to this firewall only. An empty one is formatted with ext4. One that holds anything else is refused, and nothing on it
  is changed.
- All disks of the profile share the LUN. When you enlarge the LUN, the file system grows when it is next connected.

### NVMe over TCP

```
fw# set storage-profile fast type nvme-tcp server 192.168.1.20 target nqn.2011-06.com.truenas:apps
```

The same rules as for iSCSI. `lun` is the number of the namespace, 1 if you leave it out.

### TrueNAS

```
fw# set storage-profile truenas type truenas server truenas.example.com username firewall api-key "the key"
fw# set storage-profile truenas pool tank dataset kuvryn-guard protocol nfs
```

The firewall uses [truenas-csi](https://github.com/piwi3910/truenas-csi) for it, which needs TrueNAS 25.10 or newer.

1. In TrueNAS, create the dataset for the disks directly below a pool, such as `tank/kuvryn-guard`. Give each firewall
   one of its own.
2. Create an API key for a user that may manage datasets and shares.
3. Turn on the service for the protocol: NFS, SMB, iSCSI or NVMe-oF. With SMB, `smb-username` and `smb-password` are a user of TrueNAS that the
   firewall opens the shares with.
4. If TrueNAS made its certificate itself, paste it at **CA certificate (PEM)**. `server-tls no-verify` skips the check, but
   somebody on the way can then read the API key.

Each disk has the size that you choose, 20 GB unless set. It can grow, but not shrink. Without a profile of this type,
the driver does not run.

## Add a disk

=== "Web interface"

    - **Apps and modules › App catalogue**: **Install** asks for each directory of the app where to keep it. **Local** is this
      firewall. Directories for large files come first, such as the downloads of Gonzo.
    - **Apps and modules › Containers**: **Disks on storage profiles**.
    - **Apps and modules › Virtual machines**: **Additional disks**, with a **Storage profile** for each. The disk of the system stays on the firewall.

    The menu also adds a new profile, and returns to the disk.

    ![A container with a disk on a NAS](images/gui/storage/containers+gonzo.png)

=== "Command line"

    <!-- pictures: set interface apps type bridge mode static address 192.168.50.1/24 -->

    ```
    fw# set storage-profile nas type nfs server 192.168.1.20 share /volume1/apps
    fw# set container gonzo image ghcr.io/piwi3910/gonzo:latest interface apps address auto
    fw# set container gonzo volume /config
    fw# set container gonzo disk /downloads profile nas
    fw# commit
    ```

    For an app of the catalogue, add `disk DIRECTORY=PROFILE` to `app install`. `show app-catalog gonzo` lists its directories.

    ```
    fw# app install gonzo disk /downloads=nas
    ```

- **Keep databases off NFS and SMB.** SQLite and others get corrupted there. Many apps have one in `/config`. Leave
  that on the firewall, or use iSCSI or NVMe over TCP.
- **Folder that exists.** On NFS and SMB, `folder media/films` uses a folder of the share that other devices use too. Without it, the disk gets a folder of its
  own below `kuvryn-guard`, or below `folder` of the profile.
- **Another profile** for a disk begins with an empty one. The data stays where it was, as an orphaned disk.
- **Less isolation with NFS and SMB.** Linux cannot shift the users of files there. So such a container runs without a
  user namespace of its own, with fewer rights instead. The form warns about it. Use iSCSI or NVMe over TCP for an app that is reachable from
  the internet.

## When the NAS is away

The firewall itself never waits for a storage system: it starts, commits and routes without it.

- A container or machine starts once its disks are connected. Until then its state says what it waits for.
- **NFS and SMB**: programs get errors after about a minute, and go on when the storage system is back.
- **iSCSI and NVMe over TCP**: programs wait up to two minutes. After that the disk is disconnected, and the container starts
  again when it is back.
- The log has it under **Containers**.

## Delete disks

The firewall never deletes a disk on a storage profile together with its container, app or machine. What nothing uses any more
shows as **orphaned**.

=== "Web interface"

    **Apps and modules › Storage profiles**: the bin at an orphaned disk deletes it with its data. Nothing can bring it back.

=== "Command line"

    ```
    fw> show storage
    fw> clear storage-disk PROFILE ID
    ```

A folder that existed before is never deleted. Without the profile, the firewall no longer knows its disks. Their data stays on the storage
system, and the same profile with another name does not find them.

## What to know

- [VM and pod backup](vm-backup.md) does not include these disks. Use snapshots on the storage system.
- In a [cluster](cluster.md), both firewalls would write to the same LUN, so iSCSI and NVMe over TCP are refused there, also on TrueNAS. With
  NFS and SMB, give each firewall a share or folder of its own.
- NFS, iSCSI and NVMe over TCP have no [encryption](encryption.md). Use a network of its own for storage, or SMB.
- NFS, SMB, iSCSI and NVMe over TCP were tested against Linux servers. TrueNAS was tested against a simulated one, with NFS.
