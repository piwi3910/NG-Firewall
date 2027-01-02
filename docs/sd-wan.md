# SD-WAN

<!-- pictures: set interface eth0 mode none; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set interface pppoe0 type pppoe parent eth0 username name@provider password secret; set interface wwan0 type mobile mode none mobile apn internet; delete zone outside interface eth0; set zone outside interface pppoe0 interface wwan0; set zone sites; set service sip protocol udp port 5060 -->

Several internet lines work as one, and sites are connected over whichever line
is best at the moment. All of it runs on each firewall by itself: if a hub or the
server for central management is down, everything that does not have to pass
through it goes on.

=== "Web interface"

    1. **Network › SD-WAN**: **Add line** for each internet connection, and **Add quality** for traffic with special needs.
    2. **Settings** on the same page: choose the **Default WAN links**.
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

To connect sites, give every firewall the same list of them. It holds no secrets.
<!-- pictures: set sdwan site office hub 1 public-key BxQTChsiKTA3PkVMU1phaG92fYSLkpmgp661vMPK0dg= network 10.1.0.0/16; set sdwan site warehouse network 10.2.0.0/16 -->


=== "Web interface"

    1. **Network › SD-WAN**, **Settings**: enter the name of this firewall and the zone of the tunnels.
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
| `acceleration uncompressed` | Do not compress what this site sends. Saves processor time on fast lines |
