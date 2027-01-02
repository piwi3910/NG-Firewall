# Users and sign-in

Users, groups and devices are part of the configuration. A role says what
somebody may do on the firewall: `admin`, `operator`, `viewer` or `updater`
(dynamic objects only). A policy can name users and groups. It then applies to
their devices, and with `sign-in identify-devices` to where they are signed in.
A device is recognised by its address, which can be faked, so this is not proof
of who uses it. An unknown device never matches such a policy. When a user is
turned off, expires or signs out, the connections that such a policy allowed end
within seconds.

=== "Web interface"

    1. **Users and devices › Users and groups**: **Add user** with a role, or without one for somebody who only needs policies.
    2. **Users and devices › Devices**: **Add device**, or **Add to object** in the list of [devices that the firewall found](devices.md).
    3. **Policies and objects › Policies**: name the user in a policy.

    ![A user](images/gui/users/users+ann.png)

    ![The tablet of this user](images/gui/users/devices+tablet.png)

    ![A policy for this user](images/gui/users/policies+bedtime.png)

=== "Command line"

    ```
    fw# set user ann role viewer password "a long password"
    fw# set device tablet user ann mac 02:00:00:00:00:0a
    fw# set policy bedtime from inside to outside user ann action reject
    ```

What somebody may use from elsewhere, such as the [SSL VPN portal](ssl-vpn.md), a VPN or the SSH bastion, is
under **Remote access** of the user or group. See [who may use what](ssl-vpn.md#who-may-use-what).

**Your account**, at the bottom of the menu, sets up an authenticator app, changes your password and makes API keys for
programs. On the command line, `two-factor` sets up an authenticator app, `password` changes your password and
`token add` makes an [API key](api-access.md) for a program, which sends it as `Authorization: Bearer` or in `KVGUARD_TOKEN`. `show audit` lists who signed in and changed what.
On the console, root can always set a new password for `admin`: type `kvguard`, then
`password`.

Users of the firewall whose role lets them read or change it also sign in on the
console and with SSH, in zones with `ssh` access. They get the command line and
nothing else: no shell, no files, no `scp` and no forwarding. Use the password, or a
key added with `set user ann ssh-key`. The code of a second factor is asked after
that. Only root gets a shell, on the console with its password and with SSH only with
a key in `/root/.ssh/authorized_keys`. With a password, SSH refuses root
and says so. Names with other characters than letters,
digits, dash and underscore, and names that Linux itself uses, only work in the web
interface. So do users who exist only at an outside service.

One administrator with a password on the firewall always stays. Others can sign
in through a service you add under Authentication:

![The page Authentication](images/gui/users/sign-in.png)

- **Google and other OpenID Connect services.** The firewall needs a real domain
  name, set under **System › System** as **External URL**, or with `set sign-in url`. In the Google Cloud console make
  an OAuth client of the type web application with the redirect address that the
  Authentication page shows, and enter its ID and secret. Google does not send groups:
  give each user a mail address, or name your domain and a group for everyone.
- **Microsoft 365 (Entra ID).** In the [Entra admin center](https://entra.microsoft.com),
  register an application for accounts in this directory only, with the redirect
  address that the Authentication page shows, of the type web. Make a client secret under
  **Certificates & secrets**. On the Authentication page, **Add Microsoft 365** and put the
  directory (tenant) ID into the address, then enter the application (client) ID
  and the secret. Addresses that let in every Microsoft account, such as those
  with `common`, are refused. Guests of your directory count as members of it, so
  name your mail domains if you give everyone a group. To use your groups, add the
  groups claim under **Token configuration**, best with **Groups assigned to the
  application**, and enter the object IDs of the groups as outside groups.
- **SAML.** Enter the metadata address of the service, and give it the one that
  the Authentication page shows.
- **LDAP and Active Directory.** `ldaps://`, or `ldap://` which switches to TLS.
  A connection without TLS is refused.
- **RADIUS.** Add the server under [Remote RADIUS servers](wifi-accounts.md#a-remote-radius-server)
  first. The server must send a Message-Authenticator, because answers
  without one can be forged (CVE-2024-3596).

Somebody from outside can sign in when the configuration has a user for them
(same mail address, or for LDAP and RADIUS the same name and no password), or a
group that lists one of their outside groups. Somebody removed from the service
stays signed in until the session ends, 12 hours unless you change it.

## Settings of an authentication service

In the web interface these are in the same form, rarely used ones under **More settings**.

```
fw# set sign-in provider directory type ldap server ldaps://dc1.example.com base-dn "dc=example,dc=com"
fw# set sign-in provider directory bind-user "cn=firewall,dc=example,dc=com" bind-password "a long password"
fw# set sign-in provider directory default-group staff
fw# set sign-in require-two-factor session-hours 8
```

| Setting | Meaning |
| --- | --- |
| `issuer` | OpenID Connect: address of the service, such as `https://accounts.google.com` |
| `trust-email` | OpenID Connect: also accept mail addresses that the service does not mark as verified. Only for a service whose users cannot choose their address |
| `metadata-url` | SAML: address of the description of the service. With it, `entity-id` and `sso-url` are not needed |
| `entity-id` | SAML: entity ID of the service |
| `sso-url` | SAML: sign-in address of the service |
| `base-dn` | LDAP: where to look for users and groups |
| `bind-user` | LDAP: account that may look for users, with its `bind-password`. Empty asks without an account |
| `user-attribute` | LDAP: attribute with the user name. Empty means sAMAccountName for Active Directory and uid for others |
| `groups-claim` | Claim or attribute that lists the groups of a user. Empty means groups |
| `default-group` | Group for everyone whom the service accepts. Empty means that only users and groups named in the configuration can sign in |
| `require-two-factor` | Users with a password on this firewall need a second factor |
| `session-hours` | How long a sign-in lasts, 12 hours unless set |


### Look at users and take access away

```
fw> show users
fw> two-factor enable
fw> two-factor disable
fw> token delete backup
```


`two-factor` is about your own account. An administrator turns off the second factor of somebody who lost it with
`two-factor reset` and the name of the user.
