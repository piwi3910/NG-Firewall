# SSL VPN portal

<!-- pictures: set zone outside interface eth0; set zone inside interface eth1; set acme email me@example.com accept-terms; set dns-account cloud provider cloudflare token "a token"; set certificate portal domain vpn.example.com domain *.vpn.example.com challenge dns dns-account cloud -->

A portal of its own for your users. They open its address in a browser, sign in, and see the websites,
terminals and screens that are theirs. They need no VPN program, and they never come near the web interface
of the firewall. The portal is off until you turn it on, and uses no memory while it is off.

![What a user sees](images/gui/ssl-vpn/_dashboard.png)

=== "Web interface"

    1. Let `vpn.example.com` and `*.vpn.example.com` lead to this firewall, and make a
       [certificate](certificates.md) for both. A `*` needs a proof with DNS.
    2. **Remote access › SSL VPN**: choose **On**. Under **Settings**, enter the name, the certificate and the
       zones that may reach it, such as `outside`.
    3. **Add application** for each thing to open, and choose who sees it.
    4. Review and commit.

    ![The page SSL VPN](images/gui/ssl-vpn/ssl-vpn.png)

    ![An app](images/gui/ssl-vpn/ssl-vpn+nas.png)

=== "Command line"

    ```
    fw# set user ann password "a long password"
    fw# set group staff member ann
    fw# set portal enabled host-name vpn.example.com certificate portal from outside
    fw# set portal-app nas label "Files" address 192.168.1.10 port 5001 server-tls no-verify user staff
    fw# set portal-app office-pc kind vnc address 192.168.1.20 user ann
    fw# set portal-app reception kind rdp address 192.168.1.21 user ann files
    fw# commit
    fw# exit
    fw> show portal
    ```

## What can be on it

| What | Where you add it | How it opens |
| --- | --- | --- |
| A website inside | **Add application** on the page SSL VPN | In a new tab, under a name of its own such as `nas.vpn.example.com` |
| The screen of a computer | **Add application**, with **Remote desktop (RDP)** for Windows, or **Remote desktop (VNC)** | In the browser |
| A terminal on a server | The switch **Published** under [SSH sessions](#ssh-sessions) | In the browser |
| The files of a server | The switch **File transfer** there | In the browser, next to the terminal |
| A website that you already publish | A policy with [Pre-authentication](visitor-sign-in.md). Its switch **Published** is on the page SSL VPN | In a new tab |

An app without users is shown to nobody.

## SSH sessions

The portal offers the servers of the [SSH bastion](ssh-bastion.md) that you choose, each only to its own users. Both pages show the same
servers. The bastion itself can stay off.

=== "Web interface"

    **Remote access › SSL VPN**: under **SSH sessions**, switch on **Published** for a server. **Add SSH server** makes a new one that
    is published at once.

    ![Which SSH sessions the portal has](images/gui/ssl-vpn/_sessions.png)

    ![A server on the portal](images/gui/ssl-vpn/bastion+web.png)

=== "Command line"

    ```
    fw# set ssh-server web address 192.168.1.30 login root user staff portal portal-files record
    fw# set ssh-server erp address 192.168.1.41 login root user ann
    ```

    Here the portal offers `web`, and `erp` only works with an SSH program.

Recordings, [approval](ssh-bastion.md#approve-each-session), [time ranges](ssh-bastion.md#only-at-certain-times) and
[certificates](ssh-bastion.md#ssh-certificates) of a server count on the portal too.

## Remote desktop

Users open the screen of a Windows computer in the browser, and sign in with their account on that computer. The firewall
does not need or keep its password.

=== "Web interface"

    1. On the computer: turn on **Remote Desktop** in the settings of Windows, and let the firewall reach port 3389.
    2. **Remote access › SSL VPN**: choose **Add application**, the type **Remote desktop (RDP)**, the address and who sees it.
    3. Choose **Allow file transfer** if files may be copied too.

    ![An app with remote desktop](images/gui/ssl-vpn/ssl-vpn+reception.png)

=== "Command line"

    ```
    fw# set portal-app reception kind rdp address 192.168.1.21 user ann files
    ```

- Text and pictures can be copied and pasted in both directions. Chrome and Edge do it by themselves once the user allows it.
  In other browsers, use **Paste from this device** and **Copy to this device** below the screen.
- With `files`: copy a file on the computer, and it appears below the screen to download. To upload, choose **Upload files**,
  and then paste in a folder on the computer. The browser does this, so these files are not in the log.
- The screen follows the size of the window.
- The computer must use Network Level Authentication (NLA), as Windows does by default. Computers without it, such as Linux
  with xrdp, need `without-nla`. They cannot prove who they are before they get the password.
- Sessions with RDP and VNC are in the log, but are not recorded.

## Files

With `portal-files`, users browse an SSH server next to its terminal. They upload, download, rename and delete files, with
the rights of the account on the server.

![Files of a server](images/gui/ssl-vpn/_files.png)

=== "Web interface"

    **Remote access › SSL VPN**: under **SSH sessions**, switch on **Published** and **File transfer** for the server.

=== "Command line"

    ```
    fw# set ssh-server web portal portal-files
    ```

The server needs SFTP, which most SSH servers have. The log names who copied or changed which file. Approval and time ranges
of the server count here too. Only empty folders can be deleted.

## Share a terminal

**Share this terminal** above a terminal gives a link for others. Whoever opens it sees the same screen, and can also type if you
choose **Others can type**.

- The link works only for signed-in users who may open the same server themselves, and only until you stop sharing or the terminal ends.
- You see who is there. The audit record has who joined, and a recording covers what appears on the screen for everybody.
- A terminal on a server with [approval](ssh-bastion.md#approve-each-session) cannot be shared.

## Who may use what

The setting **Remote access** of a user or group says what they may use at all. Somebody in several groups may use
what any of them allows.

| Value | Allows |
| --- | --- |
| `portal` | The SSL VPN portal |
| `vpn` | Every kind of VPN into the firewall |
| `bastion` | The SSH bastion, with an SSH program |
| `websites` | Published websites with pre-authentication |
| `none` | None of these |

Empty everywhere means no limit here. Then the apps, tunnels and servers decide, as they always do in addition.

=== "Web interface"

    **Users and devices › Users and groups**: edit a user or group and choose under **Remote access**.

    ![A group that may only use the portal](images/gui/ssl-vpn/users+partners.png)

=== "Command line"

    ```
    fw# set user carl password "another long password"
    fw# set group partners member carl access portal
    ```

The web interface and its API are not in this list, because a role decides about them. While the portal is on, users without
a role can no longer sign in to the web interface. It sends them to the portal.

## Signing in

- Users of this firewall, LDAP, Active Directory, RADIUS, Google and other services sign in as everywhere else. See
  [Users and sign-in](users.md). The sign-in is apart from the one of the web interface.
- A second factor is needed. Whoever has none sets up an authenticator app at the first visit. An LDAP or RADIUS user
  must for this also be a user of the firewall. Google, Microsoft and other sign-in services ask for it themselves.
  `set portal without-two-factor` lets people in with a password alone.
- Wrong passwords slow down and then stop further tries, for each address and each user.
- Users change their password on the portal, under their name.
- One sign-in is good for everything on the portal. When somebody is turned off, leaves a group or is signed out,
  open terminals, files and screens end within seconds.

## What protects the inside

- Only what you enter can be opened. The portal refuses addresses of the firewall itself, also when a name
  starts to lead there later.
- Each website has a name of its own, so one website can't read the sign-in of another. None of them, nor the servers
  behind, sees the session of the portal.
- A website learns who is there from the header `X-Forwarded-User`.
- The process behind the page has no rights on the firewall and asks the control service about everything.
- The log has every sign-in and every terminal and screen that is opened, and the requests to websites. Terminals of servers with `record` are
  recorded as with the bastion.
- The firewall itself connects to the servers, so policies between zones do not apply. The users of each app decide.

The pages of a website must work under another name. Most do. One that writes its inside address into its pages
needs the outside name in its own settings.
