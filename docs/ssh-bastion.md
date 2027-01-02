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
    3. **Add server** on the page SSH bastion.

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
account on the server, or set a password for the server instead. Then:

| Command | What it does |
| --- | --- |
| `ssh -p 2222 ann@fw` | Choose from a list of servers |
| `ssh -p 2222 ann+nas@fw` | Go to one server. Commands, `scp` and `sftp` work too |
| `ssh -J ann@fw:2222 root@nas` | Pass through with your own account on the server, if it has `tunnel` |

- With `record`, what appears on the screen is kept as an asciicast for 90 days
  unless you change it. What people type is not kept, except for a command
  without a screen, of which the first 1 MB in and out is kept. Files that
  `sftp` and new versions of `scp` copy are not. Tell the people who use it.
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

## Sessions and recordings

In the web interface these are in the same form, rarely used ones under **More settings**.

```
fw# set bastion idle-minutes 30 recording-days 30
fw# commit
fw# exit
fw> show recordings
fw> save-recording 20270102-ann-nas session.cast
```

- `idle-minutes` ends a session without traffic after this time. Empty means never.
- `recording-days` says how long recordings are kept. Empty means 90 days.
- `save-recording` copies a recording from the list to a file, which players for asciinema can show.
