# Threat blocking

Drops traffic from and to addresses on lists of attackers and criminals, before
any policy looks at it. It is off until you turn it on:

=== "Web interface"

    1. **Protection › Threat center › Threat blocking**: choose **On**. This picks the recommended lists and the zones where the firewall hides inside addresses.
    2. Change the lists under **Predefined feeds**, and the zones where the internet comes in under **Settings**. Each list becomes an address object.

    ![The page Threat blocking](images/gui/threat-blocking/threats.png)

=== "Command line"

    ```
    fw# set address drop type feed catalog spamhaus-drop
    fw# set address attackers type feed catalog dshield
    fw# set threat-blocking enabled zone outside list drop list attackers
    fw# commit
    fw> show threats
    fw> show log threat
    ```

- `show threat-feeds` describes the ready-made lists, who makes them and their
  terms. The firewall downloads them from their makers, not more often than they
  allow. Any other list with one address per line works too, with `url` instead of
  `catalog`, and so do dynamic objects. Feeds that need a key, TAXII and MISP are
  described under [threat center](threat-center.md#add-a-source).
- A list is an address object, so policies can use it as well. `tor-exits` is
  meant for that: it is not dangerous as such.
- Senders are judged in the zones you name, where the internet comes in.
  Elsewhere the destination counts. A device inside that tries to reach a listed
  address shows up in `show threats` and raises an alert, because it may be
  infected.
- Private addresses are never blocked here, whatever a list says. Use
  `exception` for other addresses to leave alone.
- When a list gains an address, connections with it end.
- The driver of the network card drops listed senders before the kernel spends
  time on them (XDP), if the driver can and everything on that port is in the
  zones you named. Otherwise the firewall rules do it. `show threats` tells
  which. A card may lose its link for a moment when this starts.
  The setting [XDP](home-network.md#xdp-and-other-offloads) of the port turns it off.
- Each sender and each pair of device and destination is logged once a minute at
  most. The counts have every packet.

## Update lists

`refresh-minutes` of an address object of the type `feed` or `dns` is how often the firewall updates it.
