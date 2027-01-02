# VM and pod backup

The firewall can back up your [virtual machines](virtual-machines.md), [containers](containers.md) and their pods, with
all their data, to a place outside of it. [Velero](https://velero.io/) makes the backups. This is apart from the
[copies of the configuration](configuration.md#store-copies-somewhere-else-by-itself), which hold the settings of the
firewall but no data.

Without a destination, Velero does not run and uses nothing. With one it takes about 165 MB of memory, and more while
a backup runs. It needs a firewall with 2 GB of memory or more, like all [modules](modules.md).

Disks on a [storage profile](storage.md) are not included. Use the snapshots of the storage system for those.

## Set it up

=== "Web interface"

    **Apps and modules › VM and pod backup**:

    1. Save a **Repository encryption passphrase**.
    2. **Add destination**: choose the kind of place and how to sign in there.
    3. **Add schedule**: choose what to back up, when, and how many backups to keep. Then commit.

    ![The page VM and pod backup](images/gui/vm-backup/workload-backup.png)

    ![A destination](images/gui/vm-backup/workload-backup+nas.png)

    ![A schedule](images/gui/vm-backup/workload-backup+nightly.png)

=== "Command line"

    ```
    fw# set workload-backup password "a long password"
    fw# set workload-backup destination nas type smb server 192.168.1.20 share backups folder firewall-vms
    fw# set workload-backup destination nas username firewall password "password on the nas"
    fw# set workload-backup schedule nightly destination nas time 02:30 keep 14
    fw# commit
    fw> show workload-backups
    ```

**Keep the password somewhere else too.** Nobody can read the backups without it, also not a new firewall. With another
password a new, separate set of backups begins. The older ones stay at the destination, but no longer show up and are not deleted
when they get old. Enter their password again to see and restore them.

### Destinations

All kinds of places work that also take [copies of the configuration](configuration.md#store-copies-somewhere-else-by-itself),
with the same settings: SMB, NFS, SFTP, FTPS, FTP, WebDAV, S3, Google Drive, OneDrive and Dropbox. Velero itself only
knows object storage such as S3. For the others, the firewall stands in between and looks like one to it.

- Give each firewall a folder of its own.
- A NAS in your own network is the best choice for virtual machines: the first backup sends whole disks.
- Google Drive, OneDrive and Dropbox need an app and a sign-in, [as described there](configuration.md#sign-in-with-google-drive-onedrive-or-dropbox).
  On the command line it is `sign-in workload-backup NAME`.

### Schedules

- A schedule that names no container and no machine backs up **everything**, also what you add later.
- **Schedule** makes it run only then, such as on every third Friday. See [Time ranges](time-ranges.md).
- Each backup holds everything, but later ones only send and store what changed.
- Older backups than those to keep are deleted. The last complete one always stays. The space at the destination is free a day or
  more later.
- When you delete a container or machine, it leaves its schedules. A schedule that was only for it goes too. What is stored stays, also if you delete its data on the firewall.

**Back up now** runs a schedule at once, and so does `workload-backup run nightly`.

## Restore

=== "Web interface"

    **Stored backups**: choose **Restore** at a backup, and what to restore.

    ![Restore from a backup](images/gui/vm-backup/workload-backup!restore.png)

=== "Command line"

    ```
    fw> show workload-backups
    fw> workload-backup restore BACKUP wiki
    fw> workload-backup restore BACKUP wiki as wiki-old
    ```

- **One that exists** gets its data replaced. It goes on running until the data is here, stops for a moment, and starts
  with the restored data. Its settings stay as they are.
- **Restore as** it becomes a second one next to it, with an address of its own. This is a safe way to look at old data.
- **One that was deleted** comes back with its settings. They go into the draft, so commit them. Policies and address objects for
  it do not come back: take those from an earlier version of the [configuration](configuration.md).

**On a new firewall**, add the same destination and password and commit. The backups show up within a few minutes.

## What a backup holds

- The firewall takes a snapshot of all disks and files at one moment, and backs that up. Nothing stops meanwhile.
- A virtual machine with the QEMU guest agent writes its files out just before the snapshot. Without the agent, a restored machine starts as
  after a power cut, which systems and databases are made for.
  On Debian and Ubuntu, `sudo apt install qemu-guest-agent` adds it. Restart the machine once afterwards.
- Files keep their owners, permissions and times, but not extended attributes and access lists (ACLs).
- Virtual machines need the disk layout of an installed firewall, with btrfs. All installations from the ISO have it.
- The modules of the firewall itself, such as the DNS filter, are not in these backups.

## Delete a backup, or trust a new server

```
fw> workload-backup delete BACKUP
fw> workload-backup trust-new-key nas
```

`trust-new-key` is for an SFTP server that was installed again and has another key. A destination of the type `s3` has a
`bucket`.

## When something fails

The page and `show workload-backups` tell why a destination does not work or a backup failed. The firewall tries a destination again by itself. The event
`workload-backup` can send a [notification](notifications.md) when a backup fails, works again, or a restore ended.
