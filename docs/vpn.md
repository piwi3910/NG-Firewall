# VPN

Who starts the connection decides where a VPN is in the web interface, under **Remote access**:

| Page | What is there |
| --- | --- |
| **VPN servers** | Others connect to this firewall: phones, laptops, and firewalls without a fixed address |
| **VPN clients** | This firewall connects to others: another firewall, or a VPN provider |

A WireGuard tunnel with a port of its own is a server, and one without is a client. An IPsec tunnel to another firewall
is a client when it has the address of that firewall. OpenVPN is a server or a client by its role. Tailscale, Headscale, ZeroTier, Cloudflare Tunnel, Pangolin and ngrok are in the list of
**Network › Interfaces**, next to GRE and IPIP. On the command line all of them are interfaces.

Users who only need a few websites, terminals or screens can do without a VPN program: see the
[SSL VPN portal](ssl-vpn.md).

## Phones and laptops

**Add client** on the page VPN servers shows a QR code for the WireGuard app, and so does
the command line. The device can connect at once, without a commit. A draft that
somebody works on stays as it is.

=== "Web interface"

    **Remote access › VPN servers**: **Add client**, then scan the QR code with the WireGuard app.

    ![Add a phone](images/gui/vpn/vpn!add-client.png)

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

| | WireGuard | OpenVPN | IPsec (IKEv2) |
| --- | --- | --- | --- |
| Another firewall | a peer with its public key and networks | a client with the networks behind it | role `site`, with a shared secret |
| People | a peer per device, with a file for the WireGuard app | a file for the OpenVPN app, and their own password and second factor | role `users`, with the VPN client built into their system |
| Speed | the fastest | the slowest | fast |

=== "Web interface"

    1. **Remote access › VPN servers**: **Add VPN server** with its zone.
    2. **Policies and objects › Policies**: allow what the zone may reach.
    3. **Add peer** or **Add firewall** at the tunnel, and commit.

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
    2. On the other firewall, **Remote access › VPN clients**: **Add VPN client**, then **Add server** at it, with the key that
       the first one shows and where to connect to.

    When both can reach each other, both can be servers, each with **Remote server** filled in.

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
- For a provider with OpenVPN, see [below](#connect-to-an-openvpn-server). IPsec with a user name does not work yet.

## OpenVPN for people and devices

People use the OpenVPN app with a file that you give them, and sign in with their own password on this firewall. If they
have a second factor, the app asks for the code too:

=== "Web interface"

    1. **Remote access › VPN servers**: **Add VPN server** of the type **OpenVPN**, with its zone, its address in the tunnel
       and the internet name of this firewall.
    2. **Add peer** at the tunnel for each device, and choose its user. Give the person the `.ovpn` file, and commit.
    3. **Policies and objects › Policies**: allow what the zone may reach.

    ![An OpenVPN server](images/gui/vpn/vpn+ovpn0.png)

=== "Command line"

    ```
    fw# set interface ovpn0 type openvpn mode static address 10.10.0.1/24
    fw# set interface ovpn0 openvpn public-address vpn.example.com client-network 192.168.1.0/24
    fw# set zone vpn interface ovpn0
    fw# set policy ovpn-inside from vpn to inside action allow
    fw# vpn-client ovpn0 anna-laptop user anna
    fw# commit
    ```

- The file and the password must belong to the same user. A stolen file is worth nothing without the password, and a
  password nothing without the file.
- A device without a user only needs its file. That suits a router or another firewall. Set `networks` of the client for
  what is behind it.
- `sign-in certificate` asks nobody for a password. Use it for people who only sign in with Google or another outside
  service, as they have no password here.
- Who is turned off, deleted, past the end or loses the right to use a VPN is out within seconds. A sign-in counts as long as one in the web interface,
  12 hours unless you changed it. Then the app asks again.
- The file holds a private key that the firewall does not keep. When it is lost, delete the device and add it again. The
  old file then no longer works.
- Without client networks, all traffic of the device goes through the tunnel. If the tunnel has no IPv6 address, IPv6 of
  the device is blocked meanwhile, so that nothing goes around it.
- Use `protocol tcp` with a port such as 8443 where a network blocks UDP. It is slower. The ports 22, 53, 80 and the [port of the
  web interface](install.md#port-of-the-web-interface-and-api) are taken by the firewall itself. Port 443 works as long as nothing is published on it.
- Each device keeps the same address. A change of the server's settings connects everybody again, and with a password
  they sign in again.
- The app for the command line and OpenVPN Connect ask for the code of the second factor. NetworkManager on Linux cannot.
- Passwords with letters outside of ASCII, such as é, can fail, because OpenVPN itself changes them.
- OpenVPN runs as a program outside the kernel, so it costs more processor time than WireGuard. When the kernel of the
  firewall can carry its traffic (data channel offload), OpenVPN uses that by itself. The kernel of this version cannot.

## Connect to an OpenVPN server

The firewall reads the `.ovpn` file of a VPN provider, a company or another firewall:

=== "Web interface"

    1. **Remote access › VPN clients**: **Import file**. Choose the file, a zone of its own, and the user name and password
       if the server asks for them.
    2. Read what the firewall left out, and commit.
    3. Edit the tunnel to enter the **Remote subnets**, or send internet traffic through it with a policy, as
       [above](#connect-to-a-vpn-provider).

    <!-- pictures: set interface office0 type openvpn mode none; set interface office0 openvpn role client server vpn.example.net:1194 username branch remote-network 10.70.0.0/16; set interface office0 openvpn authority "-----BEGIN CERTIFICATE-----\nMIIBeTCCAR+gAwIBAgIUKP/ykE+5xSjoIMIhO7okkHTYgX8wCgYIKoZIzj0EAwIw\nEjEQMA4GA1UEAwwHZXhhbXBsZTAeFw0yNzAxMDEyMTMzMjBaFw00NjAzMDIyMTMz\nMjBaMBIxEDAOBgNVBAMMB2V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC\nAASUtPrVdOhFcRg1dPHvFbp3/eGRaG4iuJq6RK3sfMPkeynQuxSOyAoDV6cFQAI9\njPyAxEmBytaLQdKu1SjAk13vo1MwUTAdBgNVHQ4EFgQUQpnj6VSKPrnkhpxv39kG\nfU/8bscwHwYDVR0jBBgwFoAUQpnj6VSKPrnkhpxv39kGfU/8bscwDwYDVR0TAQH/\nBAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiAyoSowwT0veKwdXoFRR6ZvkUH2X7i8\nPk4zewsiWomKhgIhAMkh2T3NxEe2O3pl3hsEw0JScKIPh5314dpk5xXQ7a9b\n-----END CERTIFICATE-----"; set zone office interface office0 -->

    ![An OpenVPN client](images/gui/vpn/vpn-clients=office0.png)

=== "Command line"

    ```
    fw# vpn-import office0 office.ovpn zone office
    fw# set interface office0 openvpn username branch password "the password"
    fw# set interface office0 openvpn remote-network 10.70.0.0/16
    fw# set policy to-office from inside to office action allow sender use outgoing
    fw# commit
    fw# run show vpn
    ```

- The firewall only takes what it knows out of the file: servers, keys and encryption. It never runs a program or
  script that the file names, and says so when there was one.
- The server decides the address of the firewall in the tunnel, but not what goes through it. The networks that it offers
  are shown, and only used when you enter them. DNS servers that it sends are not used.
- Most servers only know the address they gave out, so let the policy use the address of the tunnel as the sender.
- Compression is never used, as it can leak what is inside. Servers that force it do not work. Neither do `dev tap`,
  fixed keys without certificates, and old encryption such as Blowfish.

## People with the VPN of their system

Windows, macOS, iPhones and Android have an IPsec client built in, so nobody has to install an app:

=== "Web interface"

    1. **Remote access › VPN servers**: **Add VPN server** of the type **IPsec remote access**, with the internet name of this firewall and a network for users.
    2. **Add peer** at the tunnel for each person, which shows the password once.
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

The firewall can join a Tailscale network. This also works behind a provider that shares one address between customers:

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** of the type **Tailscale / Headscale** with its zone. Name the networks that the others may reach, and commit.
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

## Headscale

Headscale is a coordination server for Tailscale that you host yourself. The firewall is a Tailscale client of it:

<!-- pictures: delete zone vpn interface ts0; delete interface ts0 -->

=== "Web interface"

    1. On the Headscale server, make a key with `headscale preauthkeys create --user 1`.
    2. **Network › Interfaces**: **Add interface** of the type **Tailscale / Headscale**. Choose **Headscale** as coordination server, and enter its URL and the key.
    3. Approve the networks on the Headscale server: `headscale nodes approve-routes --identifier 1 --routes 192.168.1.0/24`.

    ![Joining a Headscale network](images/gui/vpn/interfaces+hs0.png)

=== "Command line"

    ```
    fw# set interface hs0 type tailscale mode none tailscale network 192.168.1.0/24
    fw# set interface hs0 tailscale server-url https://headscale.example.com auth-key 0123456789abcdef
    fw# set zone vpn interface hs0
    fw# commit
    ```

Without a key, the firewall shows the address to register it at. A firewall joins one network, of Tailscale or of
Headscale. The certificate of the server must come from a public authority.

## ZeroTier

The firewall can join a ZeroTier network, with the controller of ZeroTier or one of your own:

=== "Web interface"

    1. **Network › Interfaces**: **Add interface** of the type **ZeroTier** with the network ID, its zone and the managed routes to accept. Commit.
    2. The panel **ZeroTier** below the list shows the node ID of the firewall. Authorize it on the controller of the network.
    3. To let members reach a network behind the firewall, add a managed route there, with the ZeroTier address of the firewall as gateway.

    ![Joining a ZeroTier network](images/gui/vpn/interfaces+zt0.png)

=== "Command line"

    ```
    fw# set interface zt0 type zerotier mode none zerotier network-id 8056c2e21c000001 network 10.147.17.0/24
    fw# set zone zerotier interface zt0
    fw# set policy zerotier-web from zerotier to inside service https action allow
    fw# commit
    fw# run show vpn
    ```

- The firewall ignores addresses and routes outside the accepted ones, so the controller cannot redirect other traffic.
- The firewall opens UDP port 9993 for direct connections between members. Without one, traffic goes through a server of ZeroTier and is slower.
- Like Tailscale, it does not run in the kernel.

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

Its program is treated like a machine of its own, so the policies of its zone decide what it reaches. The same goes for
Pangolin and ngrok.

## Pangolin

Pangolin is a reverse proxy with authentication that you host on a server with a public address. It publishes
services behind the firewall without an open port. The firewall runs Newt, its connector:

=== "Web interface"

    1. Create a site of the type **Newt** in the dashboard of Pangolin, and copy its ID and secret.
    2. **Network › Interfaces**: **Add interface** of the type **Pangolin** with both, the URL of the server, a zone of its own and an unused network.
    3. **Policies and objects › Policies**: allow the zone to reach the Pangolin server, and each service that you publish.
    4. In Pangolin, add a resource with the address of the service as its target.

    ![A site of Pangolin](images/gui/vpn/interfaces+pg0.png)

=== "Command line"

    ```
    fw# set interface pg0 type pangolin mode static address 10.255.78.1/30
    fw# set interface pg0 pangolin endpoint https://pangolin.example.com site-id 31frd0uzbjvp721 secret examplesecret
    fw# set zone pangolin interface pg0 access dns
    fw# set policy pangolin-out from pangolin to outside action allow
    fw# set address shop value 192.168.1.11
    fw# set policy pangolin-shop from pangolin to inside destination shop service https action allow
    fw# commit
    ```

- Newt needs TCP port 443 and UDP ports 51820 and 21820 of the server.
- The certificate of the server must come from a public authority.
- Shell access through Pangolin is off. Newt asks its maker for a newer version at each start, but updates come with the firewall.

## ngrok

This publishes services on the cloud of ngrok without an open port:

=== "Web interface"

    1. Copy your authtoken from the dashboard of ngrok.
    2. **Network › Interfaces**: **Add interface** of the type **ngrok** with the authtoken, the endpoints, a zone of its own and an unused network.
    3. **Policies and objects › Policies**: allow the zone to reach the internet, and each service that you publish.
    4. The panel **ngrok** below the list shows the public URL of each endpoint.

    ![An ngrok agent](images/gui/vpn/interfaces+ng0.png)

=== "Command line"

    ```
    fw# set interface ng0 type ngrok mode static address 10.255.79.1/30 ngrok authtoken exampleauthtoken
    fw# set interface ng0 ngrok endpoint wiki address 192.168.1.12 port 80
    fw# set zone ngrok interface ng0 access dns
    fw# set policy ngrok-out from ngrok to outside action allow
    fw# set address wiki value 192.168.1.12
    fw# set policy ngrok-wiki from ngrok to inside destination wiki service http action allow
    fw# commit
    fw# run show vpn
    ```

Everybody on the internet reaches an endpoint, unless you set up authentication for it in the dashboard of ngrok. For a
server with a self-signed certificate, choose `protocol https-no-verify`. Plain `https` only accepts a certificate of a
public authority for the upstream address, so use its host name there.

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

## More settings of tunnels

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `wireguard client-dns` | DNS servers for new clients. IPsec and OpenVPN servers have `client-dns` too |
| `wireguard peer keepalive-seconds` | Send a packet this often to keep the path through NAT open. 25 is usual |
| `ipsec local-id` | Name this firewall gives itself. Empty means its address |
| `ipsec remote-id` | Name the other firewall gives itself. Empty means its address |
| `ipsec local-network` | Networks on this side. Empty means all, for a tunnel that follows routes |
| `tailscale auth-key` | Key from the Tailscale admin page. Without one, an administrator signs in at the address that the status shows |
| `tailscale server-url` | Address of a coordination server of your own, such as Headscale. Empty means Tailscale |
| `tailscale accept-routes` | Use the networks that other devices offer |
| `tailscale exit-node` | Offer other devices to use the internet through this firewall |


### OpenVPN client settings from the file

The `.ovpn` file sets these, and **More settings** in the dialog of the tunnel can change them:

| Setting | Meaning |
| --- | --- |
| `key-protection` | `tls-auth`, `tls-crypt` or `tls-crypt-v2`, as in the file of the server. It protects the TLS control channel |
| `shared-key` | The static key for it, as text |
| `key-direction` | With `tls-auth`: 0 or 1, usually 1 for a client. Empty uses the whole key on both sides |
| `cipher` | Data ciphers to offer. Empty means AES-GCM and ChaCha20-Poly1305 |
| `digest` | HMAC digest for `tls-auth` and CBC ciphers, `sha1` unless set |
| `framing` | The server has `comp-lzo` or `compress`. Packets get the extra byte, but are never compressed |
| `any-certificate` | Accept a certificate that is not marked as one of a server. Only for old servers |
