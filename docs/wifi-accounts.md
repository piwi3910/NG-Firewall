# 802.1X accounts (RADIUS)

<!-- pictures: set user anna -->

Access points and switches can ask the firewall who may join. Each person then
has a name and password of their own instead of one that everybody knows, and an
account can end without a change for the others. It is off until you turn it on.

=== "Web interface"

    1. **Users and devices › 802.1X accounts**: choose **On**. Under **Settings**, choose the zone of the access points. **Save to draft**.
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
