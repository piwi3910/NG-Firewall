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
    fw# commit
    fw# exit
    fw> show portal
    ```

## What can be on it

| What | Where you add it | How it opens |
| --- | --- | --- |
| A website inside | **Add application** on the page SSL VPN | In a new tab, under a name of its own such as `nas.vpn.example.com` |
| The screen of a computer | **Add application**, with **Remote desktop (VNC)** | In the browser |
| A terminal on a server | A server of the [SSH bastion](ssh-bastion.md), with **Publish on the SSL VPN portal** | In the browser. The bastion itself can stay off |
| A website that you already publish | A policy with [Pre-authentication](visitor-sign-in.md), with **Publish on the SSL VPN portal** | In a new tab |

=== "Web interface"

    **Remote access › SSH bastion**: edit the server.

    ![A server on the portal](images/gui/ssl-vpn/bastion+web.png)

=== "Command line"

    ```
    fw# set ssh-server web address 192.168.1.30 login root user staff portal record
    ```

Recordings, [approval](ssh-bastion.md#approve-each-session), [time ranges](ssh-bastion.md#only-at-certain-times) and
[certificates](ssh-bastion.md#ssh-certificates) of a server count on the portal too.

An app without users is shown to nobody. Remote desktop (RDP) is not there yet. For Windows, use a
[VPN](vpn.md).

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
  open terminals and screens end within seconds.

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
