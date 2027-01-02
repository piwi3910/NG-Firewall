# SSH bastion

<!-- pictures: set user ann role operator password "a long password" -->

One place to sign in with SSH and go on to the servers inside. People use their
own user of the firewall: a password with the second factor, or a public key.
They never see the password or key of a server. It is off until you turn it on,
runs as a process without rights on the machine, and only administrators change
it.

=== "Web interface"

    1. **Remote access › SSH bastion**: choose **On**. Under **Settings**, choose the zones that may connect. **Save to draft**.
    2. **Users and devices › Users and groups**: edit the user and add the public key.
    3. **Add SSH server** on the page SSH bastion.

    ![The page SSH bastion](images/gui/ssh-bastion/bastion.png)

    ![A server](images/gui/ssh-bastion/bastion+nas.png)

=== "Command line"

    ```
    fw# set bastion enabled from inside
    fw# set user ann ssh-key laptop key "ssh-ed25519 AAAA..."
    fw# set ssh-server nas address 192.168.1.10 login root user ann record
    fw# commit
    fw# exit
    fw> show bastion
    ```

`show bastion` prints the key of the bastion. Add it to `authorized_keys` of the
account on the server, or set a password for the server instead. [Certificates](#ssh-certificates) need neither. Then:

| Command | What it does |
| --- | --- |
| `ssh -p 2222 ann@fw` | Choose from a list of servers |
| `ssh -p 2222 ann+nas@fw` | Go to one server. Commands, `scp` and `sftp` work too |
| `ssh -J ann@fw:2222 root@nas` | Pass through with your own account on the server, if it has `tunnel` |

- With `record`, what appears on the screen is kept as an asciicast for 90 days
  unless you change it. What people type is not kept, except for a command
  without a screen, of which the first 1 MB in and out is kept. Files that
  `sftp` and new versions of `scp` copy are not. Tell the people who use it.
- Each file that `sftp`, `scp` or the portal copies, renames or deletes is in the log, with who did it. Old versions of `scp`
  (`scp -O`) show up as a command instead.
- The bastion remembers the key a server shows at the first connection and
  refuses another one. After you install a server again, use
  `clear ssh-host-key nas`. To be safe from the start, set `host-key`.
- Losing access ends open sessions within seconds, and so does
  `clear ssh-session`.
- Users of LDAP and RADIUS can sign in with their password. Google and SAML
  users need a user with an SSH key here.
- With `portal`, a server is also a terminal on the [SSL VPN portal](ssl-vpn.md).
- The firewall itself connects to the servers, so policies between zones do not
  apply to that part. The users of each server decide.

## Watch and play sessions

A session of a server with `record` can be watched while it goes on, and played again later. Sessions on the SSL VPN portal
are in the same list.

=== "Web interface"

    **Remote access › SSH bastion**: choose **Watch** next to a session, or play one under **Session recordings**. Idle time is
    left out unless you want to see it.

    ![A recording](images/gui/ssh-bastion/_player.png)

=== "Command line"

    `show recordings` lists them. Copy one with `save-recording` and play the file with `asciinema play`.

    ```
    fw> show recordings
    fw> save-recording 20270102-ann-nas session.cast
    ```

Who watches, plays or copies a recording is in the audit record. What passes through with `ssh -J` is encrypted from the user to
the server, so nobody can record it on the way.

## Approve each session

With `approval`, a user waits until an administrator lets them in. The request names the user, the address, the server and
the command.

=== "Web interface"

    1. **Remote access › SSH bastion**: edit the server and choose **Require session approval**.
    2. When somebody connects, they are under **Pending approvals** on the same page. Choose how long the approval holds, and **Approve** or **Deny**.

    ![Users who wait](images/gui/ssh-bastion/_approvals.png)

=== "Command line"

    ```
    fw# set ssh-server billing address 192.168.1.40 login root user ann approval record
    ```

    `show bastion` lists who waits. `ssh-request approve` with the request lets one session in. With a number of minutes
    behind it, the user may come back during that time, and sessions end with it. `ssh-request deny` refuses.

- Add `ssh-request` to your [notifications](notifications.md) to hear about requests.
- A request ends after 15 minutes, or when the user leaves. Nobody can approve their own.
- It does not go together with `tunnel`.

## Only at certain times

A server with [time ranges](time-ranges.md) is open to its users during these only. Open sessions end with them.

=== "Web interface"

    **Remote access › SSH bastion**: edit the server and choose **Time ranges**.

    ![A server for office hours](images/gui/ssh-bastion/bastion+erp.png)

=== "Command line"

    ```
    fw# set time-range office period week start 08:00 end 18:00 day monday day tuesday day wednesday day thursday day friday
    fw# set ssh-server erp address 192.168.1.41 login root user ann during office
    ```

## SSH certificates

With `certificate`, the bastion does not use one fixed key. It makes a new key and certificate for each connection, which end
after 5 minutes and count for one account only. The server has nothing to keep per account, and its own log names the user of the
firewall.

=== "Web interface"

    **Remote access › SSH bastion**: edit the server and choose **SSH certificate authentication**. The line with the
    authority is then under **Connect**.

=== "Command line"

    ```
    fw# set ssh-server mail address 192.168.1.42 login root user ann certificate
    ```

    `show bastion` prints the authority.

On the server, save the line of the authority as `/etc/ssh/kvguard-authority.pub`, add this to `/etc/ssh/sshd_config`, and
restart the SSH service:

```
TrustedUserCAKeys /etc/ssh/kvguard-authority.pub
```

Whoever has the authority can sign in to every account of these servers. It is a secret of the firewall, is never shown, and is
the same on both members of a cluster.

## Idle sessions and old recordings

In the web interface these are in the settings of the bastion, rarely used ones under **More settings**.

```
fw# set bastion idle-minutes 30 recording-days 30
fw# commit
```

- `idle-minutes` ends a session without traffic after this time. Empty means never.
- `recording-days` says how long recordings are kept. Empty means 90 days.
