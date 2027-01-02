# Sign-in before published servers

<!-- pictures: set acme email me@example.com accept-terms; set certificate wiki domain wiki.example.com challenge http zone outside; set certificate wiki domain login.example.com; set server-pool wiki server web1 address 192.168.1.10 port 8080; set user ann; set group staff member ann -->

A server that you publish can be reached by everybody on the internet, and its own sign-in page is
the only thing in the way. The firewall can ask first: visitors sign in on a page of the
firewall, and only then does the server see their requests. Until then nobody can try passwords or
known holes on the server itself. Other firewalls call this pre-authentication or zero trust access.

It works for policies that send visitors to a [load balancer](published-services.md) with HTTPS:

=== "Web interface"

    1. **Policies and objects › Reverse proxy**: add or edit the website.
    2. **Add › Pre-authentication**.
    3. **Users and groups** says who may enter. Empty means everyone who can sign in here.

    ![A policy that asks visitors to sign in](images/gui/visitor-sign-in/reverse-proxy=wiki.png)

=== "Command line"

    ```
    fw# set policy wiki from outside service https action allow
    fw# set policy wiki send-to pool wiki certificate wiki host-name wiki.example.com
    fw# set policy wiki sign-in enabled
    fw# set policy wiki user staff
    fw# commit
    fw> show visitors
    ```

People sign in the same way as in the web interface: with a password on this firewall and their second
factor, with LDAP, Active Directory or RADIUS, or through Google and other outside services. See
[Users and sign-in](users.md). They need no role, so they can't open the web interface with it.
A sign-in lasts 12 hours, or as long as **Users and devices › Sign-in** says.

To let your own network in without a sign-in, add a second policy from that zone
without **Pre-authentication**.

## One sign-in for all servers

Without more settings, visitors sign in at each name separately. Give the sign-in page a name of its own, and
one sign-in opens all servers that the visitor may use:

=== "Web interface"

    **Users and devices › Sign-in**: **Name where visitors of published servers sign in**.

    ![The settings for sign-in](images/gui/visitor-sign-in/sign-in~settings.png)

=== "Command line"

    ```
    fw# set sign-in visitor-host login.example.com
    ```

The name must lead to the same address as the servers, and be in the certificate of a policy
with **Pre-authentication** on port 443.

Google and other outside services only send people back to addresses they know. The page Sign-in shows
those to enter there. With one name for all servers there is one address, otherwise one for each server.

## Apps that cannot show a page

An app on a phone, a webhook or another program cannot sign in on a page. It gets the error 401. If the
server checks such requests itself, open their paths:

=== "Web interface"

    **Policies and objects › Reverse proxy**: edit the website, and enter the path under **Pre-authentication** as **Paths without authentication**.

    ![A path that is open](images/gui/visitor-sign-in/reverse-proxy=wiki--open-path.png)

=== "Command line"

    ```
    fw# set policy wiki sign-in open-path /api/webhook
    ```

Everything below the path is open too. Keep the list short, because the firewall asks nobody there.

## What the server learns

The server gets the name of the visitor in the header `X-Forwarded-User`. Many applications
can use it instead of a sign-in of their own. The firewall removes this header from
what visitors send, so nobody can choose a name. That only helps if the server can't be reached
around the firewall. The server never sees the password or the cookie of the firewall.

## Who is in

=== "Web interface"

    **Users and devices › Sign-in** lists the visitors who signed in, and can sign them out.

    ![Visitors who signed in](images/gui/visitor-sign-in/sign-in~visitors-of-published-servers.png)

=== "Command line"

    ```
    fw> show visitors
    fw> clear visitor ann
    ```

`show audit` has each sign-in and each failed one. After five failures an address has to wait. A user who is turned off,
expires, gets another password or is no longer named in the policy is out within seconds.
Visitors sign out at `/.ngfw/` on the name of the server.

## Limits

- Only for HTTPS, because without encryption others could read the password.
- A connection that stays open, such as a WebSocket, can go on after its visitor signed out, until it ends.
- Visitors stay signed in over an update without a restart. They sign in again after a restart of the whole
  firewall, and when the other member of a cluster takes over.
- With **Users with a password here need a second factor**, visitors set theirs up in the web interface first.
- Two policies for the same name and path can't have different users. Name all of them in one policy.
- Paths that begin with `/.ngfw/` belong to the firewall and never reach the server.
