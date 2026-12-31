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

You need two files. Passwords in the configuration are encrypted with a key that stays on the
firewall, so without the second file you would type them again:

- `/etc/ngfw/ngfw.conf`
- `/var/lib/ngfw/secret.key`

Put your SSH key in `/root/.ssh/authorized_keys` at the console once. Then, from your computer:

```
ssh root@192.168.1.1 cat /etc/ngfw/ngfw.conf > ngfw.conf
ssh root@192.168.1.1 cat /var/lib/ngfw/secret.key > secret.key
```

Keep them apart from each other, and the key as safe as a password. Without a key for root, `ssh
admin@192.168.1.1 "show configuration" > ngfw.txt` gives a copy with the passwords left out.

### Use a copy or edit it

As root on the firewall, put the file in its place and run `systemctl restart ngfwd`. On a machine that
was installed again, put `secret.key` back first. A file with a mistake is set aside as
`ngfw.conf.rejected`, and the last good configuration stays in force. A new password can be typed into
the file as it is, and is encrypted at the start.

To look at the differences before using a file, type `ngfw` in the shell of root, then `configure`,
`load <file>` and `show | compare`.

Interfaces have the names of the machine they were made on. On other hardware, change them first.

## From another program

The API is described in [API](reference/api.md). Make a token for the program:

```
fw> token add backup script admin
```

The `ngfw` program also works from another Linux machine: `NGFW_TOKEN=... ngfw -connect 192.168.1.1
show status`. Build it with `go build ./cmd/ngfw`.
