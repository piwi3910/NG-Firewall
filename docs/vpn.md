# VPN

## Phones and laptops

**Add phone** on the VPN page shows a QR code for the WireGuard app, and so does
the command line. The device can connect at once, without a commit. A draft that
somebody works on stays as it is.

=== "Web interface"

    **Remote access › VPN**: **Add phone**, then scan the QR code with the WireGuard app.

    ![Add a phone](images/gui/vpn/vpn!add-phone.png)

=== "Command line"

    ```
    fw> phone anna-phone user anna
    fw> phone visitor days 3 reach internet
    ```

- The first phone makes what is missing: the tunnel `phones` with a zone of the
  same name, and a copy of each policy for your own devices, so a phone may do
  the same as at home, with the same inspection. Policies for certain addresses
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

    1. **Remote access › VPN**: **Add tunnel** with its zone.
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
- IPsec devices must trust the certificate of the firewall:
  `show vpn-certificate`, or the button on the VPN page. They need nothing when you
  choose a [certificate](certificates.md) that they trust already, such as with
  `set interface ike0 ipsec certificate vpn`. It must have the server name, and an RSA key
  for Windows. Windows only offers old
  algorithms by itself. Set strong ones with `Set-VpnConnectionIPsecConfiguration`.
- IPsec protects against quantum computers when the other side can. See below.
- `set interface ts0 type tailscale mode none` joins a Tailscale network, or one
  with a coordination server of your own such as Headscale. Without an auth key,
  `show vpn` and the VPN page show where to sign in. Its traffic passes the
  policies of the firewall as well as the rules of that network. It is slower
  than the other two, because it does not run in the kernel.
- `set interface cf0 type cloudflared` with a token publishes services through a
  Cloudflare Tunnel. The program is treated like a machine of its own: its zone
  needs access to DNS, a policy to the internet, and one to each service.
- Networks behind a peer or site get a route by themselves, except 0.0.0.0/0. For
  a peer with that network, add static routes into the tunnel for what is there,
  or set `any-source` on it. Other senders count as forged.

## Protection from quantum computers

Somebody can record encrypted traffic today and read it once a large quantum computer
exists. IPsec tunnels prevent that with a second key exchange, ML-KEM, next to the usual
one. An attacker has to break both. It is on by default and used when the other side can
do it too, such as another Kuvryn Guard. Otherwise the tunnel works as before.

=== "Web interface"

    **Remote access › VPN**: edit the IPsec tunnel and choose **Protection from quantum
    computers**. A connected tunnel shows whether it has post-quantum keys.

    ![An IPsec tunnel that needs post-quantum keys](images/gui/vpn/vpn+site0.png)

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
