# Routing

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set route 0.0.0.0/0 gateway 198.51.100.1; set interface eth2 mode static address 192.0.2.2/24; set zone inside interface eth2; set address cameras value 192.168.1.128/25; set address partners value 10.20.0.0/16 -->

=== "Web interface"

    - Another way for some traffic: **Policies and objects › Policies**, **Add policy** with the part **Policy routing**.
    - OSPF, BGP, IS-IS and RIP: **Network › Routing protocols**. Each has its settings, and a list of neighbors or interfaces.
    - Tunnels: **Network › Interfaces**, **Add interface** with the type of the tunnel.
    - VRFs: **Network › VRFs**, **Add VRF**.

    ![A policy that chooses the way out](images/gui/routing/policies+backup-line.png)

    ![BGP with one neighbor](images/gui/routing/routing~bgp.png)

    ![A BGP neighbor](images/gui/routing/routing+192.0.2.1.png)

    ![A GRE tunnel](images/gui/routing/interfaces+site2.png)

    ![A VRF](images/gui/routing/vrfs+lab.png)

=== "Command line"

    ```
    fw# set policy backup-line from inside source cameras action continue way-out gateway 198.51.100.1 strict
    fw# set routing ospf interface eth2 password a-password
    fw# set routing bgp as 65001 network 10.1.0.0/16 neighbor 192.0.2.1 as 65002 accept partners bfd
    fw# set interface site2 type gre mode static address 10.255.0.1/30 tunnel remote 203.0.113.9
    fw# set vrf lab interface eth3
    ```

- **Policies** send traffic another way with `way-out`, by zone, address objects, service, user or time.
  With `continue` the policy chooses only the way, and those below decide what may pass.
  The first match with a way out counts. `strict` drops the traffic while that way is
  down, `normal` makes an exception. A policy with `app` cannot choose the way, because the app shows too late. Answers to connections from outside leave
  where the connection came in.
- **BGP, OSPF, IS-IS, RIP and BFD** run in FRRouting, which starts only when one
  of them is configured. `show routing` lists the neighbors, `show routes` the
  [routing table](#routing-table). A neighbor needs no policy to reach the firewall.
- **Tunnels** (`gre`, `ipip`, `sit`, `vxlan`, `geneve`, `l2tp`) do not encrypt.
- **EVPN** connects many sites with one VXLAN interface. BGP finds the sites and
  tells where each device is, see below.
- **VRFs** are separate routing tables. An interface in a VRF cannot offer DHCP,
  DNS or time.

## Routing table

=== "Web interface"

    Three pages begin with the **Live routing table**, which shows the routes that the firewall uses at this moment.
    What you configured yourself stands apart below it, such as **Configured static routes**.

    - **Network › Static routes** begins with the main table.
    - **Network › Routing protocols** shows the table chosen above it. Filter by **Source** to see only what other routers told.
    - **Network › VRFs** begins with the first VRF, or with the main table without one. Above the routes is a choice of all tables.

    ![All routes of the main table](images/gui/routing/routes~live-routing-table.png)

    ![The table and the neighbors of routing protocols](images/gui/routing/routing~live-routing-table.png)

    ![The routes of a VRF](images/gui/routing/vrfs~live-routing-table.png)

    - Filter and sort in the heading of each column, or type a search such as `protocol:bgp destination:10.0.0.0/8`.
    - **Route lookup** tells which route an address takes, and which one takes over when it goes.
    - The card **Routing table** of the [dashboards](dashboards.md) shows one VRF or all, and all sources or one.
      The card **Routing neighbors** shows the sessions of routing protocols. Both are on the dashboard **Network**.

=== "Command line"

    ```
    fw> show routes
    fw> show routes main protocol:bgp sort:-age
    fw> show routes lab
    fw> show routes to 10.20.1.7
    fw> show routes to 10.77.0.20 table lab
    ```

| Column | Meaning |
|---|---|
| Interface | Where the traffic leaves. Or **blackhole**, **unreachable** or **prohibit**, for a route that drops or refuses it |
| Source | An address of the firewall itself (local), the network of an interface (connected), a static route, DHCP, PPPoE, or the routing protocol |
| Distance | Decides between routing protocols. The lower wins: 20 for BGP from other networks, 110 for OSPF, 115 for IS-IS, 120 for RIP, 200 for BGP of the own network |
| Metric | Decides between routes from the same source. The lower wins |
| Age | How long a routing protocol has had the route |
| State | **Active**, **Candidate** for a route that takes over when a better one goes, or **Down** without a link or a way to the gateway |

- Distance and age exist only for routes of routing protocols, so the web interface hides both columns while there are none.
- Tables that other programs made are there too, by their number, such as 52 of Tailscale. Link-local networks and
  loopback addresses are left out, because every interface has them.
- The tables of policies with **Policy routing** and of SD-WAN are there too. Which traffic uses them is up to the
  policies, so the route of an address is the answer without them. To include policies, use
  **Alerts and automation › Diagnostics** or `test policy`.
- A VRF that has no route for an address, also no default route, uses the main table for it. The answer then says so.
  Policies still decide whether the traffic may pass.
- BGP offers only its best route for each network. What other BGP neighbors told about the same network is not shown.
- With more than 5000 routes, such as the whole internet over BGP, candidates of routing protocols are only shown for an
  address, and searching or sorting by distance and age does not work.

## Networks over several sites (EVPN)

<!-- pictures: delete vrf lab; set interface eth2 address 10.0.0.1/24 -->

=== "Web interface"

    1. **Network › Routing protocols**, part **BGP**: add each site as a neighbor with **L2VPN EVPN address family**.
    2. **Network › Interfaces**: **Add interface** with the type **VXLAN tunnel** and **EVPN control plane (BGP)**.
    3. Put it in a bridge with the port of the network, or in a VRF.

    ![A VXLAN interface with EVPN](images/gui/routing/interfaces+vx-office.png)

    ![The bridge that stretches the network](images/gui/routing/interfaces+office.png)

=== "Command line"

    ```
    fw# set routing bgp as 65001 neighbor 10.0.0.2 as 65001 evpn
    fw# set interface vx-office type vxlan mode none tunnel evpn local 10.0.0.1 id 100
    fw# set interface office type bridge mode static address 10.50.0.1/24 member eth3 member vx-office
    fw# set interface shops type vxlan mode none tunnel evpn local 10.0.0.1 id 4000
    fw# set vrf red interface shops interface eth4
    fw# set vrf red routing bgp as 65001 redistribute connected
    fw# set zone sites interface shops
    ```

- **In a bridge**, the interface stretches that network: devices at all sites
  with the same number are on one network. Policies apply to what enters or leaves
  the bridge, not between devices on it.
- **In a VRF**, without a bridge, it routes: each site announces its networks of
  the VRF, and policies decide about traffic from and to the zone of the interface.
  To announce the way to the internet, add `network 0.0.0.0/0` to the BGP settings
  of the VRF, which needs a default route in it.
- Only the BGP neighbors with `evpn` can send into the tunnel. If other sites
  send too, such as behind a route reflector, name them with `far-end`, an address
  object. EVPN does not encrypt. Across the internet, use the address of a VPN
  interface as `local`.
- `show evpn` lists the sites and the devices. Other routers work too, if they
  use VXLAN. Set `route-target` when they do not make it from the number.
- Tunnel packets are 50 bytes larger. Devices on a stretched network need an MTU
  of 1450, unless the networks between the sites carry more.
- It does not work in a cluster yet, and far ends have IPv4 addresses. One
  firewall is the gateway of a stretched network, not one at each site.

## Settings of the routing protocols

In the web interface these are in the same form, rarely used ones under **More settings**.

```
fw# set routing router-id 192.0.2.2
fw# set routing ospf interface eth2 area 0 point-to-point hello-seconds 5
fw# set routing ospf interface eth1 passive
fw# set routing ospf area 10 type stub
fw# set routing isis area 49.0001 interface eth2 metric 20
fw# set routing rip interface eth2
fw# set routing bgp max-paths 2 neighbor 192.0.2.1 hold-seconds 30
fw# set routing bfd interval-ms 200 multiplier 4
```

| Setting | Meaning |
| --- | --- |
| `router-id` | Identifies this router, written as an IPv4 address. Empty picks an address of the firewall |
| `default-route` | OSPF and IS-IS announce a default route while the firewall has one, RIP always does. For BGP it is set per neighbor |
| `passive` | The network of the interface is announced, but the firewall looks for no neighbors there. With RIP it listens without announcing |
| `point-to-point` | OSPF and IS-IS: only one neighbor can be on this link, so none is elected to speak for the network |
| `area` | OSPF: area of an interface, 0 unless set. Under `ospf`, `area` lists the areas that are not normal ones. IS-IS: the area address, such as 49.0001 |
| `system-id` | IS-IS: identifies the router, such as 1921.6800.1001. Empty derives it from the router ID |
| `metric` | IS-IS: cost of an interface, 10 unless set. The lower is preferred. Static routes have a `metric` too |
| `hello-seconds` | OSPF: time between hello packets, 10 unless set. A neighbor is dead after four |
| `max-paths` | BGP: equally good paths to use at the same time, 1 unless set |
| `hold-seconds` | BGP: silence after which a session ends, 180 unless set |
| `multihop` | BGP: hops the neighbor may be away, for one that is not on a connected network |
| `next-hop-self` | BGP: announce this firewall as the next hop to this neighbor |
| `route-reflector-client` | BGP: pass routes on between this neighbor and others of the own autonomous system |
| `interval-ms` | BFD: time between packets, 300 milliseconds unless set |
| `multiplier` | BFD: lost packets until a neighbor counts as dead, 3 unless set |


A VRF has the same settings under `vrf <name> routing`.

### Tunnels

| Setting | Meaning |
| --- | --- |
| `ttl` | Hops a tunnel packet may take, 64 unless set |
| `session-id` | L2TP: session number on this side. Empty means the same as `id` |
| `peer-id` | L2TP: tunnel number at the far end. Empty means the same as `id` |
| `peer-session-id` | L2TP: session number at the far end. Empty means the same as `peer-id` |
