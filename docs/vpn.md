# VPN

Who starts the connection decides where a VPN is in the web interface, under **Remote access**:

| Page | What is there |
| --- | --- |
| **VPN servers** | Others connect to this firewall: phones, laptops, and firewalls without a fixed address |
| **VPN clients** | This firewall connects to others: another firewall, or a VPN provider |

A WireGuard tunnel with a port of its own is a server, and one without is a client. An IPsec tunnel to another firewall
is a client when it has the address of that firewall. Tailscale and Cloudflare Tunnel are in the list of
**Network › Interfaces**, next to GRE and IPIP. On the command line all of them are interfaces.

Users who only need a few websites, terminals or screens can do without a VPN program: see the
[SSL VPN portal](ssl-vpn.md).

## Phones and laptops

**Add phone** on the page VPN servers shows a QR code for the WireGuard app, and so does
the command line. The device can connect at once, without a commit. A draft that
somebody works on stays as it is.

=== "Web interface"

    **Remote access › VPN servers**: **Add phone**, then scan the QR code with the WireGuard app.

    ![Add a phone](images/gui/vpn/vpn!add-phone.png)

=== "Command line"

    ```
    fw> phone anna-phone user anna
    fw> phone visitor days 3 reach internet
    ```

- The first phone makes what is missing: the tunnel `phones` with a zone of the
  same name, and a copy of each policy for your own devices, so a phone may do
  the same as inside your network, with the same inspection. Policies for certain addresses
  are not copied. The copies are ordinary policies: later changes of the
  originals do not reach them. The web interface and SSH of the firewall stay
  closed to phones until you give the zone access.
- A guest gets an end, and with `reach internet` a tunnel of its own,
  `vpn-guests`, that leads only to the internet. To let a guest stay longer,
  change `expires` of the device.
- Phones connect to the first dynamic DNS name, or else to the public address of
  the firewall. If your provider shares one address between customers they cannot
  reach it. Use Tailscale then.
- The settings with the private key are shown only once and not kept. For a lost
  phone, delete the device and commit.

## Tunnels

A tunnel is an interface. Put it in a zone, and policies decide what may pass.

| | WireGuard | IPsec (IKEv2) |
| --- | --- | --- |
| Another firewall | a peer with its public key and networks | role `site`, with a shared secret |
| People | a peer per device, with a file for the WireGuard app | role `users`, with the VPN client built into their system |

=== "Web interface"

    1. **Remote access › VPN servers**: **Add tunnel** with its zone.
    2. **Policies and objects › Policies**: allow what the zone may reach.
    3. **Add device** or **Add firewall** at the tunnel, and commit.

    ![A WireGuard tunnel](images/gui/vpn/vpn+vpn0.png)

    ![The tunnel in the list](images/gui/vpn/vpn.png)

=== "Command line"

    ```
    fw# set interface vpn0 type wireguard mode static address 10.8.0.1/24
    fw# set interface vpn0 wireguard listen-port 51820 public-address vpn.example.com
    fw# set zone vpn interface vpn0
    fw# set policy vpn-inside from vpn to inside action allow
    fw# vpn-client vpn0 anna-phone user anna
    fw# commit
    ```

- The firewall makes its own keys. `show vpn` lists the tunnels and its public
  keys. What `vpn-client` prints for a device is shown only once.
- A device can belong to a user. Policies can then name that user, and a
  disabled user cannot connect. The VPN password of an IPsec device is its own,
  not the one of the user.
- A user, a WireGuard peer and an IPsec client can have an end, such as
  `set user anna expires 2027-01-31T18:00:00Z`. Within seconds after it they are
  refused everywhere, as if turned off. They stay in the configuration, so a
  later end lets them in again.
- IPsec protects against quantum computers when the other side can. See [below](#protection-from-quantum-computers).
- Networks behind a peer or site get a route by themselves, except 0.0.0.0/0. For
  a peer with that network, add static routes into the tunnel for what is there,
  or set `any-source` on it. Other senders count as forged.

## Connect another firewall

With WireGuard, each side needs the public key of the other. The firewall that others can reach is the server:

=== "Web interface"

    1. **Remote access › VPN servers**: **Add firewall** at the tunnel. Enter the public key of the other firewall and the
       networks behind it.
    2. On the other firewall, **Remote access › VPN clients**: **Add tunnel**, then **Add server** at it, with the key that
       the first one shows and where to connect to.

    When both can reach each other, both can be servers, each with **Connect to** filled in.

    ![Another firewall on a WireGuard tunnel](images/gui/vpn/vpn!add-firewall.png)

=== "Command line"

    ```
    fw# set interface vpn0 wireguard peer branch public-key "BxQTChsiKTA3PkVMU1phaG92fYSLkpmgp661vMPK0dg=" network 10.20.0.0/16 endpoint branch.example.com:51820
    fw# commit
    fw# run show vpn
    ```

For IPsec, see the example [below](#protection-from-quantum-computers).

## Connect to a VPN provider

A provider gives you a WireGuard file for a router. Traffic that you choose then leaves through the provider:

=== "Web interface"

    1. **Remote access › VPN clients**: **Import file**. Choose the file and a zone of its own.
    2. **Policies and objects › Policies**: send the devices that should use it through the tunnel, and allow it with the
       address of the tunnel as the sender.

    ![Import a WireGuard file](images/gui/vpn/vpn-clients!import-file.png)

    ![A tunnel to a provider](images/gui/vpn/vpn-clients.png)

=== "Command line"

    ```
    fw# set interface provider0 type wireguard mode static address 10.2.0.2/32
    fw# set interface provider0 wireguard private-key "GFNPQh3TrV3Hj+pVUEqFHXzXgVJj/6TzHkQ3Ub1mPHk="
    fw# set interface provider0 wireguard peer nl1 public-key "BxQTChsiKTA3PkVMU1phaG92fYSLkpmgp661vMPK0dg=" endpoint nl1.example.com:51820 network 0.0.0.0/0
    fw# set zone provider interface provider0
    fw# set address television value 192.168.1.31
    fw# set policy tv-way from inside source television action continue way-out interface provider0 strict
    fw# set policy tv-provider from inside to provider source television action allow sender use outgoing
    fw# commit
    ```

- Without a policy that chooses the tunnel, nothing uses it. With `strict` the traffic stops while the tunnel is down,
  instead of leaving over your own line.
- DNS servers in the file are not used. Devices keep asking the firewall.
- Providers that only offer OpenVPN, or IPsec with a user name, do not work yet.

## People with the VPN of their system

Windows, macOS, iPhones and Android have an IPsec client built in, so nobody has to install an app:

=== "Web interface"

    1. **Remote access › VPN servers**: **Add tunnel** of the type **IPsec for people**, with the internet name of this firewall and a network for users.
    2. **Add device** at the tunnel for each person, which shows the password once.
    3. **Policies and objects › Policies**: allow what the zone may reach.

    ![An IPsec tunnel for people](images/gui/vpn/vpn+ike0.png)

=== "Command line"

    ```
    fw# set interface ike0 type ipsec mode none ipsec role users server-name vpn.example.com address-pool 10.9.0.0/24
    fw# set zone vpn interface ike0
    fw# vpn-client ike0 anna-laptop user anna
    fw# commit
    ```

- Devices must trust the certificate of the firewall: `show vpn-certificate`, or the button on the page VPN servers. They need
  nothing when you choose a [certificate](certificates.md) that they trust already, such as with
  `set interface ike0 ipsec certificate vpn`. It must have the server name, and an RSA key for Windows.
- Windows only offers old algorithms by itself. Set strong ones with `Set-VpnConnectionIPsecConfiguration`.

## Tailscale

The firewall can join a Tailscale network, or one with a coordination server of your own such as Headscale. This also
works behind a provider that shares one address between customers:

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** of the type **Tailscale** with its zone. Name the networks that the others may reach, and commit.
    2. Without an auth key, **Sign in to Tailscale** shows below the list. Click it and sign in.
    3. Approve the networks on the admin page of Tailscale too.

    ![Joining a Tailscale network](images/gui/vpn/interfaces+ts0.png)

=== "Command line"

    ```
    fw# set interface ts0 type tailscale mode none tailscale network 192.168.1.0/24
    fw# set zone vpn interface ts0
    fw# commit
    fw# run show vpn
    ```

Its traffic passes the policies of the firewall as well as the rules of that network. It is slower than WireGuard and
IPsec, because it does not run in the kernel.

## Cloudflare Tunnel

This publishes services through Cloudflare without an open port:

=== "Web interface"

    1. Make a tunnel in the dashboard of Cloudflare, and copy its token.
    2. **Network › Interfaces**: **Add interface** of the type **Cloudflare Tunnel** with the token, a zone of its own and an unused network.
    3. **Policies and objects › Policies**: allow the zone to reach the internet, and each service that you publish.

    ![A Cloudflare Tunnel](images/gui/vpn/interfaces+cf0.png)

=== "Command line"

    ```
    fw# set interface cf0 type cloudflared mode static address 10.255.77.1/30 cloudflared token eyJhIjoiZXhhbXBsZSIsInQiOiJleGFtcGxlIiwicyI6ImV4YW1wbGUifQ==
    fw# set zone cloudflare interface cf0 access dns
    fw# set policy cloudflare-out from cloudflare to outside action allow
    fw# set address nas value 192.168.1.10
    fw# set policy cloudflare-nas from cloudflare to inside destination nas service https action allow
    fw# commit
    ```

Its program is treated like a machine of its own, so the policies of its zone decide what it reaches.

## Protection from quantum computers

Somebody can record encrypted traffic today and read it once a large quantum computer
exists. IPsec tunnels prevent that with a second key exchange, ML-KEM, next to the usual
one. An attacker has to break both. It is on by default and used when the other side can
do it too, such as another Kuvryn Guard. Otherwise the tunnel works as before.

=== "Web interface"

    **Remote access › VPN clients** or **VPN servers**: edit the IPsec tunnel and choose **Protection from quantum
    computers**. A connected tunnel shows whether it has post-quantum keys.

    ![An IPsec tunnel that needs post-quantum keys](images/gui/vpn/vpn-clients+site0.png)

=== "Command line"

    ```
    fw# set interface site0 type ipsec mode none
    fw# set interface site0 ipsec remote-address 198.51.100.7 preshared-key "a long shared secret"
    fw# set interface site0 ipsec remote-network 10.30.0.0/16 post-quantum required
    fw# set zone vpn interface site0
    fw# commit
    fw# run show vpn
    ```

- `required` refuses a side that cannot do it. `off` is for equipment that fails when it
  is offered.
- The other side needs IKEv2 with ML-KEM-768 or ML-KEM-1024 as an additional key exchange
  (RFC 9370), next to an elliptic curve. strongSwan has it since 6.0.
- It protects what is sent. The shared secret and the certificates that prove who is
  there are the usual ones, because a recording does not help to forge them.
- WireGuard has no such key exchange. A shared key protects its traffic in the same way,
  if it reaches the other side over a safe path. Phones and other devices that you add
  here get one with their settings. For another firewall, set `preshared-key` of the peer
  on both sides. SD-WAN and Tailscale have none.
