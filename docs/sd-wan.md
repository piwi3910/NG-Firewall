# SD-WAN

<!-- pictures: set interface eth0 mode none; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set interface pppoe0 type pppoe parent eth0 username name@provider password secret; set interface wwan0 type mobile mode none mobile apn internet; delete zone outside interface eth0; set zone outside interface pppoe0 interface wwan0; set zone sites; set service sip protocol udp port 5060 -->

Several internet lines work as one, and sites are connected over whichever line
is best at the moment. All of it runs on each firewall by itself: if a hub or the
server for central management is down, everything that does not have to pass
through it goes on.

=== "Web interface"

    1. **Network › SD-WAN**: **Add WAN link** for each internet connection, and **Add SLA profile** for traffic with special needs.
    2. **General**, **Change** on the same page: choose the **Default WAN links**.
    3. **Policies and objects › Policies**: **Add policy** with the part **Policy routing**, the lines in their order, and the quality.

    ![Lines and quality](images/gui/sd-wan/sdwan.png)

    ![An internet line](images/gui/sd-wan/sdwan+fiber.png)

    ![The way out for calls](images/gui/sd-wan/policies+calls.png)

=== "Command line"

    ```
    fw# set sdwan line fiber interface pppoe0 number 1 target 9.9.9.9
    fw# set sdwan line lte interface wwan0 number 2 target 1.1.1.1
    fw# set sdwan default-line fiber
    fw# set sdwan default-line lte
    fw# set sdwan quality voice latency-ms 150 jitter-ms 30 loss-percent 2
    fw# set policy calls from inside service sip action continue way-out line fiber line lte quality voice
    ```

- Each line is measured twice a second. After five lost measurements it is down,
  and new connections take the next one. `show sdwan` shows the delay, its
  variation, the loss and what is in use.
- A policy takes the first of its lines that is good enough for its
  `quality`. `prefer` can choose the shortest delay, the steadiest or the least
  loss instead, or `share` the connections by the `weight` of the lines.
- Connections to the internet break when they change the line, because the
  address changes. Those between sites go on.

## Steer by tag and traffic shaper

Traffic that is classified already does not need a policy for its way out. **Steering rules** take the
[traffic tags](tags.md) and the [traffic shapers](bandwidth.md) that exist, and choose the WAN links for them.

=== "Web interface"

    1. **Policies and objects › Traffic tags**: add a tag, and a tagging rule for the phones. Give the tag the DSCP `ef`.
    2. **Policies and objects › Traffic shaping**: add a shaper with a low priority, and choose it in the policy for backups.
    3. **Network › SD-WAN**: **Add steering rule** for the tag, with both links and the SLA profile.
    4. **Add steering rule** for the shaper, with the link that backups may fill.

    ![A steering rule for calls](images/gui/sd-wan/sdwan+calls.png)

=== "Command line"

    ```
    fw# set tag voice number 1 dscp ef
    fw# set tagging phones from inside dscp ef tag voice
    fw# set bandwidth backups priority low
    fw# set policy backups from inside to outside action continue service ssh bandwidth backups
    fw# set sdwan steering calls tag voice line fiber line lte quality voice
    fw# set sdwan steering backups bandwidth backups line lte
    ```

- **Order**: policies with a way out of their own (or from the standard of their zones) come first, and the first policy that
  matches counts. A policy that gives a steered bandwidth counts as one with a way out. Then come the steering rules for tags,
  and the rest takes the default links.
- **Options** are those of a policy: `prefer`, `quality`, `site` for the internet connection of a hub, and `strict`, which
  drops the traffic while none of its links works.
- **Known networks** stay reachable: a steering rule only moves traffic to the internet and to other sites.
- **Not steered**: what comes in on a WAN link, traffic in a VRF, tags that a policy sets with `set-tag`, and bandwidths of policies
  that look at apps. Those are decided after the link is chosen.
- `show sdwan` names the rule next to the links in use, and `test policy` tells which rule steers a connection.

## QoS in tunnels

Tunnels between sites are encrypted, so nothing on the line can see which packets are urgent. The firewall therefore copies
the class of each packet to the outer header:

| Traffic | DSCP outside |
| --- | --- |
| Bandwidth with the priority `low`, `normal`, `high`, `highest` | `cs1`, `cs0`, `af41`, `ef` |
| Anything else | The DSCP of the packet, such as the one that its tag writes |

- [Traffic shaping](bandwidth.md) of the line then puts calls in a tunnel before downloads in a tunnel, when
  sending here and when receiving at the other site, as far as the provider leaves the DSCP alone.
- A tag or a bandwidth belongs to one firewall. At the other site, a tagging rule can match the DSCP inside, which
  arrives unchanged.
- `set sdwan hide-dscp` (**Suppress DSCP on the outer header**) keeps the class from the providers. Then all tunnel traffic
  waits in one queue.
- Connections that WAN optimization accelerates have no class outside.

## Connect sites

To connect sites, give every firewall the same list of them. It holds no secrets.
<!-- pictures: set sdwan site office hub 1 public-key BxQTChsiKTA3PkVMU1phaG92fYSLkpmgp661vMPK0dg= network 10.1.0.0/16; set sdwan site warehouse network 10.2.0.0/16 -->


=== "Web interface"

    1. **Network › SD-WAN**, **General**, **Change**: enter the name of this firewall and the zone of the tunnels.
    2. **Add this firewall** makes its entry with its key. **Add site** adds the others.
    3. **Policies and objects › Policies**: allow traffic to and from that zone.

    ![The hub in the list of sites](images/gui/sd-wan/sdwan+office.png)

=== "Command line"

    ```
    fw# set sdwan name warehouse zone sites
    fw# set sdwan site office hub 1 public-key ... network 10.1.0.0/16
    fw# set sdwan site office line 1 address office.example.com
    fw# set sdwan site warehouse public-key ... network 10.2.0.0/16
    fw# set sdwan site warehouse line 1
    fw# set policy to-sites from inside to sites action allow
    ```

- With central management, put the list of sites in a shared configuration. The
  button "Collect from the firewalls" on its SD-WAN page fills it, and gives the
  server the same list. Mark the hubs and check the addresses afterwards.
- Each firewall makes its key at the first commit with a name. `show sdwan`
  prints the public one.
- All sites connect to the hubs over every pair of lines, with WireGuard. A site
  behind the address translation of a provider needs no address of its own. Sites
  with `direct` also connect to each other.
- A second hub takes over when the first cannot be reached. Policies at the hub
  decide what may pass from site to site.
- `way-out site office` in a policy sends traffic to the internet through that hub.
- **WAN optimization** (`set sdwan acceleration enabled`, on both firewalls) makes TCP
  connections between sites faster over slow, long or lossy lines. The firewalls
  take over the connection on the line between them: lost packets do not slow it
  down, the first data goes along with the first packet, and what can be
  compressed is. Policies, inspection and the log at both ends see the real
  addresses, and the rest goes on without it when a proxy stops.
  `show acceleration` tells what it does. Encrypted data does not get smaller.
  Some things change: a program is connected before the server has answered, so
  a closed port shows as a connection that ends at once (`except-service` leaves a
  service alone), and accelerated connections end when a hub or the proxy fails.
- Limits: four lines for each site and four hubs. No VRFs. What a policy
  route sends into a tunnel does not use the fast path. IPv6 connections to the internet change to another
  provider only with `strict`, because their addresses belong to one provider.

## Measurements and quality between sites

In the web interface these are in the same form, rarely used ones under **More settings**.

| Setting | Meaning |
| --- | --- |
| `interval-ms` | Time between two measurements of a line, 500 milliseconds unless set |
| `site-quality` | Quality that traffic between sites needs. Policies can ask for another one |
| `hide-dscp` | Do not copy the class of traffic to the outside of tunnels |
| `acceleration uncompressed` | Do not compress what this site sends. Saves processor time on fast lines |
