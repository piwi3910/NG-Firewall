# Changing the configuration

The web interface, the command line and other programs all use one API and one configuration.

## Draft, commit, confirm

Changes go into a draft that everybody shares. Nothing happens until you commit it:

=== "Web interface"

    Each page changes the draft. The bar at the top counts the changes.

    ![The bar with uncommitted changes](images/gui/configuration/_draft.png)

    **Review and commit** lists them. **Commit** checks everything and applies it as a whole.

    ![Review and commit](images/gui/configuration/_commit.png)

    Then a bar asks **Is everything still working?** Choose **Keep the change** within 5 minutes, or the previous version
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

    **Firewall itself › History** lists the versions. **View** shows what one changed. **Go back to this
    version** first shows what changes on the firewall, and then uses that version. Like any commit, it
    undoes itself unless you choose **Keep the change** in time.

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

Sign in as `admin` or another [user of the firewall](users.md), at the machine or with `ssh`. `?` lists
what can come next, Tab completes, and words can be shortened as long as they are clear. `run` uses a
command from outside while configuring.

| Settings | Example |
| --- | --- |
| Change | `set policy web from inside to outside action allow` |
| Lists | Set a word again to add to it: `set zone inside interface eth2` |
| Remove | `delete zone inside interface eth2` |
| Order | `move policy web before other` |
| Look | `show policy web`, or `show \| set` for the commands that make the draft |

SSH takes a single command too: `ssh admin@192.168.1.1 "show status"`.

All of it is listed in [Commands](reference/commands.md) and [Settings](reference/settings.md).

## The configuration file

`/etc/ngfw/ngfw.conf` is the real configuration, as readable text in the form that `show
configuration` prints. The firewall loads it at every start. Only root can open it, because only root
has a shell. Passwords in it are encrypted with `/var/lib/ngfw/secret.key`, which stays on the firewall.

### Make a copy

On the page **History**, choose **Download a backup** and give it a password of at least 10
characters. It protects the passwords and keys in the file, and with it the file works on any
firewall, also after a new installation. Without a password, only this firewall can read them.

![Download a backup](images/gui/configuration/history!download-a-backup.png)

From the command line, `backup <file>` does the same with `ngfw -connect` on your own computer.

Not in the file: logs, recordings, API tokens, second factors, certificates from Let's Encrypt and the
data of containers.

### Use a copy

On the page **History**, choose **Load a file**. It goes into the draft, so you see the differences before
you commit. In configuration mode of `ngfw -connect`, `load <file>` and `show | compare` do the same.

### Edit it on the firewall

In an emergency, root can change `/etc/ngfw/ngfw.conf` itself and run `systemctl restart ngfwd`. A file
with a mistake is set aside as `ngfw.conf.rejected`, and the last good configuration stays in force. A new
password can be typed into the file as it is, and is encrypted at the start.

Interfaces have the names of the machine they were made on. On other hardware, change them first.

## From another program

The API is described in [API](reference/api.md). Make a token for the program:

=== "Web interface"

    **Your account**, at the bottom of the menu: enter a name under **API tokens** and choose **Make token**. It is shown only once.

    ![Make a token](images/gui/configuration/account~api-tokens.png)

=== "Command line"

    ```
    fw> token add backup script admin
    ```

The `ngfw` program also works from another Linux machine: `NGFW_TOKEN=... ngfw -connect 192.168.1.1
show status`. Build it with `go build ./cmd/ngfw`.
