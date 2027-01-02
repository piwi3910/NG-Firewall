# Changing the configuration

The web interface, the command line and other programs all use one API and one configuration.

## Draft, commit, confirm

Changes go into a draft that everybody shares. Nothing happens until you commit it:

=== "Web interface"

    Each page changes the draft. The bar at the top counts the changes.

    ![The bar with uncommitted changes](images/gui/configuration/_draft.png)

    **Review and commit** lists them. **Commit** checks everything and applies it as a whole.

    ![Review and commit](images/gui/configuration/_commit.png)

    Then a bar asks **Confirm the commit** Choose **Confirm commit** within 5 minutes, or the previous version
    returns by itself.

=== "Command line"

    ```
    fw> configure
    fw# set zone guest interface eth2
    fw# show | compare
    fw# commit check
    fw# commit comment "Guest network"
    fw# confirm
    ```

- `commit` checks everything and applies it as a whole, or not at all. **Unless you type `confirm`
  within 5 minutes, the previous version returns.** So a change that cuts off your own connection
  undoes itself. `cancel` goes back at once.
- `commit confirmed 20` waits 20 minutes. `commit permanent` does not ask, such as in a script.
- `discard` drops the draft.

## Versions

Every commit is kept as a numbered version, the last 200 of them. `show history` lists them, `show
version 12` tells what one changed, and `show audit` who did what.

=== "Web interface"

    **System › History** lists the versions. **View** shows what one changed. **Go back to this
    version** first shows what changes on the firewall, and then uses that version. Like any commit, it
    undoes itself unless you choose **Confirm commit** in time.

    ![The page History](images/gui/configuration/history.png)

    ![Going back to an earlier version](images/gui/configuration/_go-back.png)

=== "Command line"

    ```
    fw# rollback 1 commit check
    fw# rollback 1 commit
    fw# confirm
    ```

    `rollback 1 commit` uses the version before the running one, and `rollback 1 commit check` only shows
    what that changes. `rollback 1` alone loads it into the draft, where you can still change it.

An earlier version comes back as a new one, so nothing disappears from the list. It replaces the draft:
the web interface warns if that has uncommitted changes, and the command line refuses until you type
`discard`. Users keep the passwords they have now.

## The command line

In the web interface, **Terminal** at the top opens the command line over the lower part
of the page, without a second sign-in. It stays open while you choose other pages in the menu, and they
show what you change in it. A click on the page minimizes it. It stays connected, and **Terminal** brings
it back. Drag its
upper edge to make it larger, or open it in a window of its own.

![The terminal over a page](images/gui/configuration/_terminal.png)

Or sign in as `admin` or another [user of the firewall](users.md), at the machine or with `ssh`.

`?` lists what can come next, Tab completes, Ctrl C stops a command, and words can be shortened as long
as they are clear. `run` uses a command from outside while configuring.

| Settings | Example |
| --- | --- |
| Change | `set policy web from inside to outside action allow` |
| Lists | Set a word again to add to it: `set zone inside interface eth2` |
| Remove | `delete zone inside interface eth2` |
| Order | `move policy web before other` |
| Look | `show policy web`, or `show \| set` for the commands that make the draft |

SSH takes a single command too: `ssh admin@192.168.1.1 "show status"`.

The terminal in the web interface can do what your role allows and closes when you sign out. It cannot
read or write files, such as for `backup` and `load`: use the page **History** for those. To work on a
firewall that this one [manages](central-management.md), choose it at the top first.

All of it is listed in [Commands](reference/commands.md) and [Settings](reference/settings.md).

## The configuration file

`/etc/kvguard/kvguard.conf` is the real configuration, as readable text in the form that `show
configuration` prints. The firewall loads it at every start. Only root can open it, because only root
has a shell. Passwords in it are encrypted with `/var/lib/kvguard/secret.key`, which stays on the firewall.

`show configuration` prints the running configuration, or a part of it. `show version` tells what one committed version
changed:

```
fw> show configuration interface
fw> show version 12
```

### Make a copy

On the page **History**, choose **Download backup** and give it a password of at least 10
characters. It protects the passwords and keys in the file, and with it the file works on any
firewall, also after a new installation. Without a password, only this firewall can read them.

![Download a backup](images/gui/configuration/history!download-backup.png)

From the command line, `backup <file>` does the same with `kvguard -connect` on your own computer.

The images of the login page for guests stand at the end of the file, as comments, up to 8 MB together.

Not in the file: logs, recordings, API keys, second factors, certificates from Let's Encrypt and the
data of containers and virtual machines.

### Store copies somewhere else by itself

The firewall can store a copy after every commit that was confirmed, on a NAS, a server or in the
cloud. Once a day it looks whether the newest one is still there. When it fails several times, that is
an event for [notifications](notifications.md).

=== "Web interface"

    **System › Backups**: **Add destination**. **Back up now** tries it, also before the commit.

    ![A place for copies](images/gui/configuration/backups+nas.png)

=== "Command line"

    ```
    fw# set backup nas type sftp server nas.example.com username firewall folder backups file-password "a long password"
    fw# commit
    fw# exit
    fw> test backup nas
    fw> show backups
    ```

- `sftp` signs in with a password, or with the key of the firewall that `show backups` prints. The
  folder must exist. The firewall remembers the key of the server and refuses another one. After you
  installed the server again, `test backup nas trust-new-key` accepts the new key.
- The other kinds of place are in the table below.
- `file-password` protects the passwords in the copies. You need it to use one, so keep it somewhere
  other than on the firewall.
- `encrypt everything` also hides your networks and policies. Use it for a place you do not run yourself.
- The newest 30 copies stay. `keep` changes that. Other files in the folder are not touched.

| Type | For | Good to know |
|---|---|---|
| `sftp` | A NAS or server with SSH | Encrypted. The best choice for a server of your own |
| `ftps` | An FTP server with encryption | Port 21 turns encryption on, port 990 has it from the start. For a certificate the server made itself, set its fingerprint as `certificate`. A test shows it |
| `ftp` | An old FTP server | **Everybody on the way can read the password and the copies.** Only inside your own network, with `encrypt everything` and a password used nowhere else |
| `smb` | A shared folder of Windows or a NAS | `share` is its name, `folder` is in it. Needs SMB 2 or newer. The password stays hidden and nobody can change a copy on the way, but without encryption on the server one can read it |
| `nfs` | A shared folder of Linux or a NAS | `share` is the exported path, such as `/volume1/backups`. Needs NFS version 3. There is no password: allow the address of the firewall on the server. The firewall comes as root, which most servers turn into a guest, so that one needs the right to write. Nothing is encrypted on the way |
| `webdav` | Nextcloud and most NAS systems | Encrypted with an `https` address |
| `s3` | Amazon and services like it | Encrypted with an `https` address |
| `google-drive`, `onedrive`, `dropbox` | Cloud storage | Needs an app that you register once, and a [sign-in](#sign-in-with-google-drive-onedrive-or-dropbox) |

Give the firewall a user of its own that can only reach this folder. In a cluster, only one member
stores copies.

### Sign in with Google Drive, OneDrive or Dropbox

These services only let in apps that they know. Kuvryn Guard has no app of its own there, so you register
one in your account. That takes some minutes, once, and the same app works for all your firewalls. The
firewall needs no public address: you sign in with a browser on any device.

=== "Google Drive"

    1. Open the [Google Cloud console](https://console.cloud.google.com/) and make a project.
    2. Under **APIs & Services › Library**, enable the **Google Drive API**.
    3. Set up the consent screen. With Google Workspace, choose **Internal** as the audience. Without it,
       choose **External** and publish the app, because Google ends the sign-in of an app in testing after 7 days.
    4. Under **Credentials**, make an **OAuth client ID** of the type **TVs and Limited Input devices**. Copy
       its client ID and client secret.

    The firewall only sees the files it made itself. It makes the folder `Kuvryn Guard`, or the one you set
    as `folder`. You can move the folder in Drive.

=== "OneDrive"

    1. Open [App registrations](https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade)
       in Microsoft Entra and choose **New registration**. Choose who may use it: your organization, or also
       personal accounts.
    2. Under **Authentication**, allow **public client flows**.
    3. Under **API permissions**, add the delegated permissions **Files.ReadWrite.AppFolder** and
       **offline_access** of Microsoft Graph.
    4. Copy the **Application (client) ID**. For an organization, also copy the **Directory (tenant) ID**.

    The copies are in OneDrive under **Application control**, in a folder with the name of the app. Some organizations block
    signing in with a code (device code flow) in Conditional Access. Then an administrator has to allow it
    for this app.

=== "Dropbox"

    1. Open the [App Console](https://www.dropbox.com/developers/apps) and choose **Create app**, with
       **Scoped access** and **App folder**.
    2. Under **Permissions**, allow **files.metadata.read**, **files.content.read** and **files.content.write**.
    3. Copy the **App key**.

    The copies are in Dropbox under **Application control**, in a folder with the name of the app.

Then sign in:

=== "Web interface"

    Add the place with these values. Choose **Sign in** in its row, open the page on any device and enter the
    code. For Dropbox it is the other way round: the page shows a code, which you enter here. Then **Store a
    copy now** tries it, and a commit turns it on.

    ![A place in Google Drive](images/gui/configuration/backups+drive.png)

=== "Command line"

    ```
    fw# set backup drive type google-drive client-id 123-abc.apps.googleusercontent.com client-secret GOCSPX-secret
    fw# set backup drive encrypt everything file-password "a long password"
    fw# exit
    fw> sign-in backup drive
    fw> test backup drive
    fw> configure
    fw# commit
    ```

<!-- pictures: set backup drive token a5a898a58aca:example -->

When you take the access away in the account, or the service ends it, the copies fail and say that you
have to sign in again.

A destination of the type `s3` has a `bucket`.

### Use a copy

On the page **History**, choose **Import**. It goes into the draft, so you see the differences before
you commit. In configuration mode of `kvguard -connect`, `load <file>` and `show | compare` do the same.

### Edit it on the firewall

In an emergency, root can change `/etc/kvguard/kvguard.conf` itself and run `systemctl restart kvguardd`. A file
with a mistake is set aside as `ngfw.conf.rejected`, and the last good configuration stays in force. A new
password can be typed into the file as it is, and is encrypted at the start.

### Names and uuids

In the file, settings refer to each other by name, so that it stays readable. Each entry of a list also has a
`uuid`, which says that it is still the same entry when its name changes. The firewall writes these itself, also
into a configuration from before they existed.

- To rename something in the file, change its name and leave its `uuid`. Everything that uses the old name follows
  when the firewall reads the file.
- If another entry gets the old name at the same time, such as when two exchange their names, settings in the file
  mean what they say there: they name the one that has the name now.
- Leave the `uuid` out of a new entry. The firewall gives it one.
- `show` and `show | compare` leave them out. The API has them, and a program can rename an entry by sending it back
  with the same `uuid` and another name.

Interfaces have the names of the machine they were made on. On other hardware, change them first.

## From another program

The API is described in [API](api.md). Make an [API key](api-access.md) for the program:

=== "Web interface"

    **Your account**, at the bottom of the menu: choose **New API key** and enter a name. Turn off **Changes need approval** if the program commits by itself. The key is shown only once.

    ![Your API keys](images/gui/configuration/account~api-keys.png)

=== "Command line"

    ```
    fw> token add backup script admin
    ```

The `kvguard` program also works from another Linux machine: `KVGUARD_TOKEN=... kvguard -connect 192.168.1.1
show status`. Build it with `go build ./cmd/kvguard`.
Up to version 0.2.13 it was called `kvguard`. That name still works, and so do `NGFW_TOKEN` and tokens that start with `kvguard_`.
