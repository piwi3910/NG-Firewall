# Updates

An update is one signed file with our packages, the kernel and everything else of
Debian that a firewall has. Upload it on the page Updates, or let the firewall find
the latest version. It looks once a day, and installs nothing by itself unless you
[set a time for that](#set-times-and-automatic-updates):

=== "Web interface"

    1. **Firewall itself › Updates**: look for a new version, or choose a file from your computer.
    2. **Install**, and then **Restart** into it.

    ![The page Updates](images/gui/updates/updates.png)

=== "Command line"

    ```
    fw> update check
    fw> update install                    # what was found online
    fw> show updates
    fw> update start 0.2.0                # restart into it, or name its partition: update start b
    ```

`update install <file>` takes a file, which needs no internet. It works in the shell of root, after
typing `ngfw`, because other users have no files on the firewall. The page Updates takes a file from
your computer.

## Channels

The channel decides which versions your firewall gets:

| Channel | Gets | For example, 2.1.3 is offered |
|---|---|---|
| Every release (`releases`), the default | Major, minor and patch releases | 2.1.4, 2.2.0, 3.0.0 |
| Major versions only (`major`) | The first release of each major version | 3.0.0 |
| Security fixes for the version in use (`security`) | Releases with security fixes that have the same first two numbers | 2.1.4, if it fixes a security problem |
| Everything (`nightly`) | All releases, and what was built last night. Less tested | 2.1.4+build512 |

=== "Web interface"

    1. **Firewall itself › Updates**, below **Channel and times**: choose the channel.
    2. **Save to draft**, and then commit.

=== "Command line"

    ```
    fw# set updates channel security
    ```

When a later version has security fixes that your channel leaves out, the page Updates, `show updates`
and an alert say so. Install that version with **Install it anyway**, or with `update install held`.

A firewall never goes back to an older version by itself. If you leave the channel `nightly`, it keeps
its build until a later release is out.

## Set times and automatic updates

Say when the firewall looks for new versions, and what it does then. This one looks every night, and
installs and restarts in the night to Sunday:

=== "Web interface"

    1. **Firewall itself › Updates**, below **Channel and times**: enter when to look.
    2. Choose what happens **When there is a new version**, and enter when to install it.
    3. **Save to draft**, and then commit.

    ![Channel and times](images/gui/updates/updates~channel-and-times.png)

=== "Command line"

    ```
    fw# set updates check-time 02:00
    fw# set updates automatic restart
    fw# set updates install-time 03:30
    fw# set updates install-day sunday
    ```

- `automatic install` prepares the new version next to the running one, and you restart when it suits
  you. `automatic restart` also restarts into it, which stops all traffic for one or two minutes.
- Times are in the time zone of the firewall, `set system time-zone`. Work begins within three hours
  after the set time, or waits for the next one. So a slow download does not end in a restart during
  the day.
- The firewall looks once more right before it installs, so it takes the latest version.
- A version that does not work is undone as always, and not tried again. An alert tells you how each
  update ended.
- A restart waits while a commit is not confirmed.
- In a [cluster](cluster.md), the two members never restart together. The one that does not lead goes
  first. The other one follows when that version has proven itself, and stays as it is if it did not,
  or if its partner is away.

`show updates` and the page Updates tell the next times.

## How an update works

The disk has two partitions for the system, A and B. When A runs, an update goes to B, and the next one to A
again. The page Updates and `show updates` tell which one runs and which version is on each. One runs, and the new version
is installed in a copy on the other, so the running one is not touched and traffic
goes on. After the restart, the new version is on trial. It
stays once everything that worked before works again: the control service, the web
interface, the configuration, interfaces with their addresses, services and
modules. Otherwise the firewall restarts again after at most 10 minutes, and the
old version is back with its configuration. A new version that hangs is restarted
by a watchdog after 15 minutes. If it hangs before Linux itself runs, switch the
machine off and on, and the old version starts.

The version before stays on its partition. Go back to it with **Switch to A** or **Switch to B** on the page Updates, or with `update start`, or choose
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

Make the tag with a message, `git tag -a 2.1.4`, which says what is new and is shown on the firewall. A
line that starts with `Security:`, such as `Security: a guest could sign in`, makes it a release with
security fixes. For firewalls that stay on an earlier version, such as 2.1 when 2.2 is out, tag a fix
made on top of the last 2.1 release.

Each night, what changed on `main` is tested and published as a nightly build. The release
[channels](https://github.com/piwi3910/NG-Firewall/releases/tag/channels) has the last three, and the list
`versions.json` in which firewalls look for versions. `set updates url` names another list or a single
update file, for a server of your own. The list is only a guide: a firewall believes what the signed
update itself says about its version and its security fixes.

Install from the newest ISO and then update, which brings everything since. Releases
and builds from `main` are signed with the repository secret `UPDATE_KEY`, made with
`ngfw-update key`. A firewall accepts the key of the build it was installed from, so
losing that key means installing from an ISO again. Other builds use a key that
nobody keeps.
