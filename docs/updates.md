# Updates

A firewall has four kinds of software, and each has updates of its own. **Check for updates** asks for all of
them at once:

| Part | Where updates come from | What happens |
|---|---|---|
| Kuvryn Guard | Our releases | Most run without a restart |
| Base OS: Debian and the kernel | The servers of Debian, which sign them | Installed on the other partition, and used after a restart |
| Modules, such as Nexora for the DNS filter, Fast LLM Proxy for the AI gateway, Suricata and K3s | Our updates of each module | Only the module pauses for a moment |
| Your containers | The registry of each image, such as Docker Hub | The newer image goes into the draft |

The firewall looks once a day, and installs nothing by itself unless you
[set a time for that](#set-times-and-automatic-updates):

=== "Web interface"

    1. **System › Updates**: **Check for updates**.
    2. **Update** or **Install** next to the part. **Show packages** lists what is newer in Debian.
    3. If a part needs a restart, choose **Switch to B**, or A, when it suits you.

    ![The page Updates](images/gui/updates/updates.png)

=== "Command line"

    ```
    fw> update check
    fw> show updates
    fw> update install                      # Kuvryn Guard
    fw> update install base-os
    fw> update install module dns-filter
    fw> update install container web         # then commit
    fw> update start b                      # if it needs a restart
    ```

If the firewall does not work with an update, what was there before returns by itself. Only for a container you go
back to the earlier configuration yourself.

### What is new

The first time you open the web interface after an update, it shows what each version since your last visit
brought, with links to the changes on GitHub. Each person sees it once. The list comes with the version, so
only the links need internet. Nexora and Fast LLM Proxy, which run in the modules for the DNS filter and the AI
gateway, have such a list too. It is shown after an update of the module as well. To read it again:

=== "Web interface"

    **System › Updates**: **Release notes**.

    ![What is new in each version](images/gui/updates/updates!release-notes.png)

=== "Command line"

    ```
    fw> show changelog          # the newest version
    fw> show changelog all
    fw> show changelog modules  # Nexora and Fast LLM Proxy
    ```

GitHub has the same list in
[CHANGELOG.md](https://github.com/azrtydxb/Kuvryn-Guard/blob/main/CHANGELOG.md). Updates of the base OS, of
modules with the programs of others, and of your containers are not in it. Somebody who signs in for the first time
sees what the last update of the firewall brought.

### Without internet

A release is one signed file with our packages, the modules, the kernel and everything else of Debian that a
firewall has, as they were when it was made. Upload it on the page Updates, or use `update install <file>` in the
shell of root, after typing `kvguard`, because other users have no files on the firewall. The update of a module is
such a file too.

## Base OS

Debian publishes fixes when they are ready, also between our releases. The firewall asks the servers of Debian
itself (`deb.debian.org` and `security.debian.org`), checks their signatures, and shows which packages are newer
and which of those fix security problems. An alert tells you about new security fixes.

Installing them does not touch the running system: they go into a copy on the other partition, and traffic goes
on. After the restart, they are [on trial](#how-an-update-with-a-restart-works) like a new version of the firewall.
A version of Kuvryn Guard that waits on the other partition stays there, and gets the newer parts of Debian as
well. If you update Kuvryn Guard or a module meanwhile, the other partition follows.

## Modules

An update of a module is made for the latest release of Kuvryn Guard. If yours is older, update that first, which
brings the newest modules too. The module is replaced in the running system, and the version before returns if
it does not work.

Each night, the modules are built with the newest programs and libraries, tried on a firewall in a virtual
machine, and published if they changed.

The version of a module has two parts, such as `9bba745f28e5 (0.2.3+m202701010604)`: first that of the program in
it, which for Nexora and Fast LLM Proxy is a commit, then that of its package. The package is from a release, here 0.2.3,
and if the module was updated since, the time when that was built follows, here 1 January 2027, 06:04 UTC.

## Containers

For an app of the [app catalogue](containers.md#newer-apps-and-versions), the newest version in the catalogue counts, which was tried. For
other containers, the firewall asks the registry of each image whether the same version was built again, for example with security
fixes, and whether there is a later version with the same first number: 1.30 for 1.29, but not 2.0. **Add to draft**
names the exact image, so nothing changes until the commit, and going back to an earlier configuration brings the
earlier image back. The data of the container does not go back, so make a backup first.

- Containers are never updated by themselves.
- We have not tried the versions of containers that are not from the app catalogue.
- An image that is named only by its digest, or that needs a password, cannot be checked.

## Channels

The channel decides which versions of Kuvryn Guard your firewall gets. The base OS and modules do not depend on it:

| Channel | Gets | For example, 2.1.3 is offered |
|---|---|---|
| Every release (`releases`), the default | Major, minor and patch releases | 2.1.4, 2.2.0, 3.0.0 |
| Major versions only (`major`) | The first release of each major version | 3.0.0 |
| Security fixes for the version in use (`security`) | Releases with security fixes that have the same first two numbers | 2.1.4, if it fixes a security problem |
| Everything (`nightly`) | All releases, and what was built last night. Less tested | 2.1.4+build512 |

=== "Web interface"

    1. **System › Updates**, below **Release channel and schedule**: choose the channel.
    2. **Save to draft**, and then commit.

    ![The channel](images/gui/updates/updates~release-channel-and-schedule--channel.png)

=== "Command line"

    ```
    fw# set updates channel security
    ```

When a later version has security fixes that your channel leaves out, the page Updates, `show updates`
and an alert say so. Install that version with **Install anyway**, or with `update install held`.

A firewall never goes back to an older version by itself. If you leave the channel `nightly`, it keeps
its build until a later release is out.

## Set times and automatic updates

Say when the firewall looks for new versions, and what it does then. This one looks every night, and
installs and restarts in the night to Sunday:

=== "Web interface"

    1. **System › Updates**, below **Release channel and schedule**: enter when to look.
    2. Choose what happens **Update policy**, and enter when to install it.
    3. **Save to draft**, and then commit.

    ![Channel and times](images/gui/updates/updates~release-channel-and-schedule.png)

=== "Command line"

    ```
    fw# set updates check-time 02:00
    fw# set updates automatic restart
    fw# set updates install-time 03:30
    fw# set updates install-day sunday
    ```

- For a day such as every third Friday, or for dates of your choice, use a [time range](time-ranges.md)
  with `install-during` in place of a time.
- Updates of modules are installed at that time too, one after the other.
- Newer parts of Debian are installed at that time once they have waited for 30 days, or for 7 days if they fix
  security problems, because each time needs a restart.
- `automatic install` installs the new version. If it needs a restart, you do that when it suits you.
  `automatic restart` does that too, which stops all traffic for one or two minutes.
- Times are in the time zone of the firewall, `set system time-zone`. Work begins within three hours
  after the set time, or waits for the next one. So a slow download does not end in a restart during
  the day.
- The firewall looks once more right before it installs, so it takes the latest version.
- A version that does not work is undone as always, and not tried again. An alert tells you how each
  update ended.
- Nothing is installed while a commit is not confirmed.
- In a [cluster](cluster.md), the two members never restart together. The one that does not lead goes
  first. The other one follows when that version has proven itself, and stays as it is if it did not,
  or if its partner is away.

`show updates` and the page Updates tell the next times.

`check-day` limits the search to some days of the week. Empty means every day.

## Updates without a restart

An update goes into the running system when it changes nothing but our own programs. The kernel goes on
with the rules, the connections, the routes and the tunnels, so traffic through the firewall does not
stop. The control service starts again, and with it the web interface, which is away for some seconds.
A page that was open during the update says so and loads the new version when you go to another page.
Everybody stays signed in.
Other services start again only if their own program changed:

| Service | What people notice when it changed |
|---|---|
| Recognition of apps, web application firewall | Nothing, or a request that takes a moment longer |
| SSL inspection, acceleration between sites | Connections that pass through it at that moment end, and are made again |
| SSL VPN portal | Terminals and screens in the browser end. Websites go on |
| SSH bastion, Tailscale, ZeroTier, Cloudflare Tunnel, Pangolin, ngrok | Sessions through it end. The tunnels connect again by themselves |
| Intrusion prevention, DNS filter | A short pause, only when the program itself is new |
| Clusters | The other member takes over for a moment |

Then the firewall checks that everything that worked before works again, as after a restart. If it does
not, the version before is installed again, also without a restart, and an alert tells you why. The same
happens at the next start if the power goes in the middle.

### The other partition

The other partition is the backup. It has an earlier version that worked, for the case that the running
system is damaged. When it is five updates or a week behind, the next update first copies the running
version there. To do that now:

=== "Web interface"

    1. **System › Updates**, below **Boot partitions**: **Synchronize**.
    2. Read which version is replaced, and confirm with **Synchronize**.

    ![Synchronize the other partition](images/gui/updates/updates!synchronize.png)

=== "Command line"

    ```
    fw> update synchronize
    fw> show updates
    ```

- The version that was there is gone, so you can no longer go back to it. A problem that the running version
  has is then on both partitions.
- Traffic goes on, and nothing restarts. The progress is on the page Updates and in `show updates`.
- The firewall compares the programs and the kernel of the copy with the running ones, and tries the
  configuration with it. Only then can the copy be started. If the power goes in the middle, the partition counts as
  empty, and the running version starts as always. Synchronize again then.
- It is refused during an update, while the running version is on trial, and while a commit waits for its
  confirmation. A version that is installed and waits for a restart is never replaced: switch to it first.

### Updates that need a restart

Some updates still need one, and the page Updates and `show updates` say why:

- They change how the firewall starts, or need a newer part of Debian.
- Their makers ask for it, for example because a hole in the kernel is closed.

They are installed on the other partition, and nothing changes until you restart into it.

An update without a restart leaves Debian and the kernel as they are. Update the [base OS](#base-os) when a
restart suits you.

Services whose settings changed restart once, each for a moment. Internet lines over PPPoE, IPsec tunnels and
Wi-Fi go on without one, because a restart would cut them. They take new settings of the service, such as tighter
limits on what it may do, at the next restart of the firewall.

## How an update with a restart works

The disk has two partitions for the system, A and B. The page Updates and `show updates` tell which one runs and
which version is on each. The new version is installed in a copy on the partition that does not run, so the
running one is not touched and traffic goes on. After the restart, the new version is on trial. It
stays once everything that worked before works again: the control service, the web
interface, the configuration, interfaces with their addresses, services and
modules. Otherwise the firewall restarts again after at most 10 minutes, and the
old version is back with its configuration. A new version that hangs is restarted
by a watchdog after 15 minutes. If it hangs before Linux itself runs, switch the
machine off and on, and the old version starts.

The version before stays on its partition. Go back to it with **Switch to A** or **Switch to B** on the page Updates, or with `update start`, or choose
it in the boot menu. It uses the configuration of today. If it cannot read
that, it uses the newest one from before an update that it can read. Logs, recordings and the data of containers are shared by all
versions. The root password and other changes made by hand in `/etc` belong to one
version.

A slow machine can get more time: write the seconds for a trial to
`/etc/kvguard/trial-seconds`. Kernel arguments go in `/etc/kvguard/cmdline`, followed by
`/usr/lib/kvguard/kvguard-update entry`.

## Releases

Pushing a tag such as `2.1.0` publishes a release, once its tests passed:

| Release | Such as | Has | Tests |
|---|---|---|---|
| Major | `2.0.0` | ISOs, images for ARM boards, and update files | All |
| Minor | `2.1.0` | Update files | All, without the installation on arm64 |
| Patch | `2.1.1` | Update files | The quick ones, and the update itself with the way back |

A change of the installer reaches new installations with the next major release, or with an ISO built by hand.

Write in `CHANGELOG.md` first what the version brings. `packaging/changelog.py 2.1.4` adds its part with the pull
requests since the version before, to make better by hand. If that is missing, the build adds it with the message of
the tag. The release on GitHub gets the same text.

Make the tag with a message, `git tag -a 2.1.4`, which says what is new and is shown on the firewall. A
line that starts with `Security:`, such as `Security: a guest could sign in`, makes it a release with
security fixes. A line such as `Restart: a hole in the kernel is closed` makes firewalls install all of the
release, with Debian, and restart. Use it when that cannot wait. For firewalls that stay on an earlier version, such as 2.1 when 2.2 is out, tag a fix
made on top of the last 2.1 release.

The workflow `Modules` builds the updates of modules for the latest release each night. Builds of `main`, releases
and updates of modules take the newest patch of K3s, the newest Debian and the newest commits of
Nexora and Fast LLM Proxy whose checks passed (`packaging/newest.py`).

Each night, what changed on `main` is tested and published as a nightly build. The release
[channels](https://github.com/azrtydxb/Kuvryn-Guard/releases/tag/channels) has the last three, and the list
`versions.json` in which firewalls look for versions. `set updates url` names another list or a single
update file, for a server of your own. The list is only a guide: a firewall believes what the signed
update itself says about its version and its security fixes.

Install from the newest ISO and then update, which brings everything since. Releases
and builds from `main` are signed with the repository secret `UPDATE_KEY`, made with
`kvguard-update key`. A firewall accepts the key of the build it was installed from, so
losing that key means installing from an ISO again. Other builds use a key that
nobody keeps.
