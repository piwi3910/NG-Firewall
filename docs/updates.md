# Updates

An update is one signed file with our packages, the kernel and everything else of
Debian that a firewall has. Upload it on the page Updates, or let the firewall find
the latest release. It looks once a day and installs nothing without you:

=== "Web interface"

    1. **Firewall itself › Updates**: look for a new version, or choose a file from your computer.
    2. **Install**, and then **Restart** into it.

    ![The page Updates](images/gui/updates/updates.png)

=== "Command line"

    ```
    fw> update check
    fw> update install                    # what was found online
    fw> show updates
    fw> update start 0.2.0                # restart into it
    ```

`update install <file>` takes a file, which needs no internet. It works in the shell of root, after
typing `ngfw`, because other users have no files on the firewall. The page Updates takes a file from
your computer.

The disk has two partitions for the system, A and B. One runs, and the new version
is installed in a copy on the other, so the running one is not touched and traffic
goes on. After the restart, the new version is on trial. It
stays once everything that worked before works again: the control service, the web
interface, the configuration, interfaces with their addresses, services and
modules. Otherwise the firewall restarts again after at most 10 minutes, and the
old version is back with its configuration. A new version that hangs is restarted
by a watchdog after 15 minutes. If it hangs before Linux itself runs, switch the
machine off and on, and the old version starts.

The version before stays on the disk. Go back to it with `update start`, or choose
it in the boot menu. It uses the configuration of today, or the one it had last if
it cannot read that. Logs, recordings and the data of containers are shared by all
versions. The root password and other changes made by hand in `/etc` belong to one
version.

A slow machine can get more time: write the seconds for a trial to
`/etc/ngfw/trial-seconds`. Kernel arguments go in `/etc/ngfw/cmdline`, followed by
`/usr/lib/ngfw/ngfw-update entry`.

## Releases

Pushing a tag such as `2.1.0` publishes a release, once its tests passed:

| Release | Such as | Has | Tests |
|---|---|---|---|
| Major | `2.0.0` | ISOs, images for ARM boards, and update files | All |
| Minor | `2.1.0` | Update files | All, without the installation on arm64 |
| Patch | `2.1.1` | Update files | The quick ones, and the update itself with the way back |

A release that changes the installer has ISOs and images too.

Install from the newest ISO and then update, which brings everything since. Releases
and builds from `main` are signed with the repository secret `UPDATE_KEY`, made with
`ngfw-update key`. A firewall accepts the key of the build it was installed from, so
losing that key means installing from an ISO again. Other builds use a key that
nobody keeps.
