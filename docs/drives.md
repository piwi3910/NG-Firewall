# Mirrored drives

With two drives, the firewall can keep everything on both: the system, the version before,
the configuration, logs and data. When one drive fails, it goes on with the other, also after a
restart. You can do this while installing, or at any time later without installing again.

## What you need

- A second drive of about the size of the first one, or larger. Drives sold with the same size fit.
- A firewall installed from the ISO on a drive of 16 GB or more. The small ARM boards start from
  one drive only.

Three or four drives work too. Each has everything, so more drives add safety and not space.

## Set it up

While installing, the installer asks for a second drive when it finds one.

On a firewall that runs:

=== "Web interface"

    1. **Firewall itself › Drives** shows the drives with their serial numbers.

        ![The page Drives](images/gui/drives/drives.png)

    2. Choose **Mirror to this drive** for the empty one, and confirm.

        ![Confirm the drive to erase](images/gui/drives/drives!mirror-to-this-drive.png)

=== "Command line"

    ```
    fw> show drives
    fw> drive mirror sdb erase
    ```

**Everything on that drive is erased.** Then the firewall

1. copies itself to the new drive while traffic goes on,
2. restarts once from the new drive, like after an [update](updates.md): if something that worked
   before does not work now, it returns to the first drive by itself,
3. erases the first drive and fills it again from the new one, while traffic goes on.

Changes to the configuration that somebody makes during the restart are lost if the firewall returns
to the first drive.

`show drives` tells how far it is. The firewall survives the loss of a drive from the moment
both show as mirrored.

## When a drive fails

The event `storage-drive-failed` goes to your [alerts](monitoring.md), and the page Drives shows which drive
it is, with its serial number.

1. Shut the firewall down, unless your drives can be changed while it runs.
2. Replace the drive with an empty one, and start the firewall.
3. Add the new drive. No restart is needed.

=== "Web interface"

    **Firewall itself › Drives**: choose **Add to the mirror** for the new drive, and confirm.

=== "Command line"

    ```
    fw> show drives
    fw> drive mirror sdb erase
    ```

The names, such as `sdb`, can change when a drive is missing. So look at the serial number.

A start without one of the drives takes up to a minute longer, once. If the firewall does not start at all,
choose the other drive in the boot menu of the machine.

To take out a drive that still works, do this before you unplug it:

=== "Web interface"

    **Firewall itself › Drives**: choose **Take out** for the drive, and confirm.

=== "Command line"

    ```
    fw> drive remove sdb erase
    ```

## How it works

Each drive has the same partitions: one for the firmware with the boot loader, the systems A and B, the
configuration, and the data. All but the first are arrays of Linux (`md`, RAID 1). On top are
the same file systems as on a single drive: ext4 for the systems and the configuration, and
Btrfs for logs and data. ZFS is not possible, because the kernel only loads modules that
Debian signed, and there is none for ZFS.

Once a month the firewall reads everything on all drives. A place that cannot be read any more is
written again from the other drive.

## Limits

- A mirror is not a backup. Keep [copies of the configuration](configuration.md#make-a-copy)
  somewhere else.
- When a drive returns wrong data without an error, Btrfs notices it for logs and data, but
  cannot tell which drive is right.
- A drive that was unplugged for a while and is plugged in again is not used by itself. Add it again, which
  fills it from the start. Do not start the firewall from such a drive alone, because it has the
  configuration of that time.
- Only mirrors: no RAID 5 or 6, and no striping. A firewall has little data.
- Larger drives do not give more space to a mirror that exists.
- A firewall that is mirrored cannot return to a single drive as if there had never been a mirror. It
  runs on one drive, but keeps telling that the other is missing.
