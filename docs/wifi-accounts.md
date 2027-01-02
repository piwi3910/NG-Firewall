# 802.1X accounts (RADIUS)

<!-- pictures: set user anna -->

Access points and switches can ask the firewall who may join. Each person then
has a name and password of their own instead of one that everybody knows, and an
account can end without a change for the others. It is off until you turn it on.
If you have a RADIUS server already, the firewall can [use that one](#a-remote-radius-server) instead.

=== "Web interface"

    1. **Users and devices › 802.1X accounts**: choose **Built-in**. Under **Built-in server**, choose the zone of the access points. **Save to draft**.
    2. **Add access point or switch** with its address and a secret.
    3. **Add account** for each person.
    4. **Users and devices › Devices**: a device can join without a password, with a VLAN of its own.

    ![The page 802.1X accounts](images/gui/wifi-accounts/radius.png)

    ![An account](images/gui/wifi-accounts/radius+anna.png)

=== "Command line"

    ```
    fw# set radius enabled from inside
    fw# set radius-client ap-hall address 192.168.1.10 secret kd83-hhf2-9sla-0dke
    fw# set network-account anna user anna vlan 20 password "blue horse 17"
    fw# set network-account visitor vlan 30 password welcome-2027 expires 2027-01-15T00:00:00Z
    fw# set device printer mac 00:11:22:33:44:55 admit vlan 40
    fw# commit
    fw> show radius
    ```

- **802.1X accounts** in the web interface suggests a password and a secret. Write
  them down, as they are not shown again after saving.
- On the access point, choose WPA2 or WPA3 Enterprise (802.1X on a switch), with
  the address of the firewall on that network, port 1812, port 1813 for
  accounting, and the secret.
- Devices join with PEAP (MSCHAPv2) or TTLS. They must trust the certificate of the
  firewall, which `show vpn-certificate` prints, and may ask for its domain,
  `radius.ngfw.internal`. A device that does not check it can be tricked into
  giving its password to a false access point. `set radius certificate wifi` shows
  another [certificate](certificates.md), and devices then ask for the name in it.
- Policies for a user apply to devices that joined with an account of that user,
  on networks that the firewall itself routes.
- `admit` lets a printer or camera in by its hardware address, when the access
  point or switch asks for that. Others can fake such an address, so give those
  devices a VLAN of their own.
- Access points are told to ask again every hour. A device that is already
  connected can stay up to an hour after its account ends, or longer when the
  access point ignores this. Its user loses the policies at once.
- The configuration contains the network passwords, because this way of signing
  in needs them. They are not the passwords of the firewall users.
- In a cluster both members answer. After a failover the policies know a device
  again when its access point next asks.

## A remote RADIUS server

The features of the firewall use its built-in RADIUS server unless you choose remote
ones, such as FreeRADIUS, Microsoft NPS or Cisco ISE. That choice counts for:

- **Wi-Fi networks of this firewall** with WPA2/WPA3-Enterprise. Each can have another
  choice of its own under **RADIUS server** on the interface.
- **Signing in**, when you add RADIUS under **Users and devices › Authentication**. This covers the web
  interface, the command line, the SSL VPN portal, the SSH bastion, the proxy and OpenVPN.
  Users with a password on the firewall still use that one. See [Users](users.md) for who may sign in.

=== "Web interface"

    1. **Users and devices › 802.1X accounts**, **Remote RADIUS servers**: add each server with its address and the
       shared secret. Add the firewall as a client on the server with the same secret.
    2. **Test** tells whether the server answers and accepts a user. This works before a commit.
    3. Choose **Remote** at the top, then the servers under **Remote RADIUS** in the order in
       which to ask them. **Save to draft**.
    4. To sign in with it, **Users and devices › Authentication**, **Add identity provider** of the type RADIUS. Leave
       **RADIUS servers** empty.

    ![Remote RADIUS servers in use](images/gui/wifi-accounts/_remote.png)

    ![A remote RADIUS server](images/gui/wifi-accounts/radius+office.png)

=== "Command line"

    ```
    fw# set radius-server office address 192.168.1.20 transport udp secret 7Hq2-example-Zr81 accounting
    fw# set radius-server backup address 192.168.1.21 secret 7Hq2-example-Zr81
    fw# set radius use remote
    fw# set radius server office
    fw# set radius server backup
    fw# set sign-in provider office type radius
    fw# commit
    fw> test radius office
    fw> test radius office anna
    fw> show radius
    ```

- **Failover.** The next server is asked when one does not answer. A refusal is final. At
  sign-in the firewall waits `timeout-seconds`, 5 unless you change it, and for a minute
  asks a server that was silent last. A Wi-Fi network moves on after about 45 seconds of
  silence, and nobody new can join until then. It stays with the server that answers until
  that one falls silent or the Wi-Fi settings change.
- **Exceptions.** `set interface wlan0 wifi radius built-in` keeps one Wi-Fi network on the built-in
  server, which then runs by itself. `set interface wlan0 wifi radius remote` and
  `set interface wlan0 wifi radius-server backup` choose servers for one network.
  `set sign-in provider office radius-server backup` does so for signing in.
- **Other access points and switches** that send their requests to the firewall get no
  answer while the built-in server does not run. Enter the remote server there, or keep
  the built-in one with `set radius enabled`.
- **Encryption.** RADIUS over UDP hides only the password, with MD5. Use it on a network
  you trust or through a VPN. For signing in, a server can also use RadSec, which is RADIUS over TLS:
  `set radius-server office transport tls`, with `certificate` for the authority of the
  server and `client-certificate` for the one that the firewall shows. Wi-Fi networks need
  UDP and an IP address.
- At sign-in, an answer needs a Message-Authenticator, because one without it can be forged
  (CVE-2024-3596).
- `accounting` reports to the server who joins and leaves the Wi-Fi networks. `accounting-port`
  is 1813 unless you change it, and `port` 1812, or 2083 with TLS.
- Only administrators can change remote servers, because these decide who signs in.

What does not work: policies for a user do not match devices that joined a Wi-Fi network through a
remote server, because the firewall cannot verify their names. IPsec and WireGuard have
credentials of their own for each device and ask no RADIUS server. The captive portal uses
vouchers. The built-in server does not sign anybody in to the firewall.
