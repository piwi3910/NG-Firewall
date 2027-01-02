# Cluster of two firewalls

<!-- pictures: without examples -->

Two firewalls can work as one. When one fails, the other takes over its
addresses, and connections go on. Connect the same ports of both to the same
networks, and one spare port of each directly to the other with a cable:

=== "Web interface"

    1. On the first firewall, **Multiple firewalls › Cluster**: choose the port with the cable, then **Create cluster**.
    2. Invite the other one there. This makes a code.
    3. On the second firewall, enter the code on the same page.

    ![The page Cluster before there is one](images/gui/cluster/cluster.png)

=== "Command line"

    ```
    first>  cluster create fw-1 eth3
    first>  cluster invite fw-2
    second> cluster join <the code it prints>
    first>  show cluster
    ```

Both have the same configuration from then on, and you can change it on either.
The addresses of the interfaces belong to the cluster, so devices keep using the
ones they know.

- **Active/backup** is the start: the first member does all the work and the other
  waits. After a repair the work stays where it is.
- **Active/active** gives the second member interfaces of its own. Traffic between
  interfaces on different members crosses the cable. With a public address for
  each member, both can use the same internet line:

    === "Web interface"

        **Multiple firewalls › Cluster**: choose **Edit** at a member, and then its interfaces and addresses.

    === "Command line"

        ```
        fw# set cluster member fw-2 interface guest
        fw# set cluster member fw-2 address 203.0.113.3/24
        ```

    Each still takes over everything when the other fails, so one must be able to
    carry all of it. `set cluster failback false` keeps the work where it is after
    a repair.
- **Updates**: `cluster standby fw-1` hands its work over first, and `cluster
  active fw-1` gives it back. [Automatic updates](updates.md#set-times-and-automatic-updates)
  update one member after the other.
- A member that loses the connection on a port hands over its work if the other
  one has more working ports. When only the cable breaks, the members still see
  each other through the networks, so they do not both take the same address.

If both were changed while they could not reach each other, the one with more
changes wins, and an event tells you. The other configuration stays in the
history of its firewall.

Limits: two members, with ports of the same names and the same software version.
Lines that get their address from the provider (DHCP and PPPoE) reconnect at a
failover, which ends the connections through them. Connections through a
published service or the SSH bastion, decrypted connections, and sign-ins to the web interface, start
again. A draft that is not committed stays on its firewall, and so do logs and
SSH recordings.

Everything else follows the work:

- **VPN, Tailscale, ZeroTier, Cloudflare Tunnel, Pangolin and ngrok** run on the member that serves their
  interface and connect again after a failover, which can take half a minute.
  Give a tunnel to the member that has the internet address it uses.
- **Routing protocols** run on the first member, or on the one that replaces it.
  With them, one member does all the work.
- **SD-WAN** measures and chooses lines, and has the tunnels to other sites, on
  the member that does the work. `show sdwan` on the other one shows no lines.
  With SD-WAN, one member does all the work.
  Accelerated connections to other sites end at a failover, and new ones are
  accelerated again as soon as the firewalls have found each other.
- **Mobile connections** need a modem and a SIM card in each member. Only the
  member that does the work goes online with its own. With a mobile connection,
  one member does all the work.
- **DNS filtering** runs on both members, each with its own log of questions.
- **VRFs, Tailscale and ZeroTier** belong to the first member while both work.
- **Your own containers** run on the member that serves their network. The other
  one starts them at a failover, which can take a few minutes, and has its own
  copy of their data: what a container saved on one is not on the other.
- **Virtual machines** do the same. The machine on the other member has disks of its own, so it is another
  system with the same name and address.
- **The watchdog** follows a rule on the member that has the interface or container.
- **Dynamic DNS, monitors, schedules and device discovery** work on one member
  at a time. Discovery only joins networks that the same member serves.
- **IPv6 networks from the provider** reach only interfaces of the member that
  has the internet line.
- **Bridges** of several ports always use [RSTP](home-network.md#spanning-tree), because both
  members join the same networks. The switches must not block it with BPDU guard.
  After an update from a version with classic STP, a bridge keeps that until the member restarts, so that the update stops no traffic.

## Standby, and leaving the cluster

```
fw> cluster standby fw-2
fw> cluster active fw-2
fw> cluster remove fw-2
fw> cluster leave
```

`active` lets a member on standby work again. `remove` takes a member out. `leave`, on the last member or on a removed
one, ends the cluster there.
