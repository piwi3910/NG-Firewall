# Changing the configuration

The web interface, the command line and other programs all use one API and one configuration.

## Draft, commit, confirm

Changes go into a draft that everybody shares. Nothing happens until you commit it:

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
- In the web interface, the bar at the top shows the uncommitted changes, with a button to review
  and commit them.

## Versions

Every commit is kept as a numbered version, the last 200 of them. `show history` lists them, `show
version 12` tells what one changed, and `show audit` who did what.

```
fw# rollback 1
fw# commit
```

`rollback 1` loads the version before the running one into the draft. On the page History, "Load into
draft" does the same.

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
has a shell.

### Make a copy

Choose "Download a backup" on the page History, or type `backup <file>` with the command line on your
own computer (see [below](#from-another-program)). Give the file a password, and it also works after a
new installation or on another firewall. Without one, only this firewall can read the passwords and
keys in it, because they are encrypted with `/var/lib/ngfw/secret.key`, which stays there.

Logs, recordings, API tokens, second factors, certificates from Let's Encrypt and the data of
containers are not in the file.

### Use a copy or edit it

"Load a file" on the page History and, in configuration mode, `load <file>` put a file into the draft,
so you see the difference before you commit.

In an emergency, root can edit `/etc/ngfw/ngfw.conf` itself and run `systemctl restart ngfwd`. A file
with a mistake is set aside as `ngfw.conf.rejected`, and the last good configuration stays in force. A
new password can be typed into the file as it is, and is encrypted at the start.

Interfaces have the names of the machine they were made on. On other hardware, change them first.

## From another program

The API is described in [API](reference/api.md). Make a token for the program:

```
fw> token add backup script admin
```

The `ngfw` program also works from another Linux machine: `NGFW_TOKEN=... ngfw -connect 192.168.1.1
show status`. Build it with `go build ./cmd/ngfw`.
