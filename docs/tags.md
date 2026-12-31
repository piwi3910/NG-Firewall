# Traffic and route tags

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set route 0.0.0.0/0 gateway 198.51.100.1; set interface eth2 mode static address 192.168.20.1/24; set zone guest interface eth2 access dns access ping; set address phones value 192.168.1.32/28 -->

Tags mark traffic and routes, so that other features can act on them. A tag is on a whole connection, in both directions.

=== "Web interface"

    1. **Firewall › Traffic tags**: **Add tag** for each tag.
    2. On the same page, **Add tagging rule** sets a tag as traffic arrives.
    3. Then use the tag: policies, NAT, policy routes and speed limits have a field **Only with these tags**, and policies also **Set the tag**.

    ![Tags and tagging rules](images/gui/tags/tags.png)

    ![A tagging rule](images/gui/tags/tags+phones.png)

    ![A policy route for the tag](images/gui/tags/policy-routes+calls.png)

=== "Command line"

    ```
    fw# set tag voice number 1 dscp ef
    fw# set tag partner number 2 community 65001:200
    fw# set tag bulk number 3
    fw# set tagging phones from inside source phones tag voice
    fw# set route-policy calls from inside tag voice gateway 198.51.100.1
    fw# set policy guests from guest to outside action allow set-tag bulk
    fw# set source-nat bulk to outside tag bulk address 203.0.113.7
    fw# set routing ospf redistribute static redistribute-tag partner
    ```

- **Tagging rules** look at a connection as it arrives, before port forwards and
  before the way out is chosen. The first match sets the tag. They can ask for
  the priority (DSCP) that a phone or switch wrote into the packet.
- **Policies** match tags, and `set-tag` replaces the tag. That is too late for
  policy routes and port forwards, but counts for source NAT and speed limits.
- Port forwards, source NAT, policy routes with or without SD-WAN, and speed
  limits match tags with `tag`.
- A tag with `dscp` writes that priority into every packet, which traffic shaping and
  other routers follow. Those connections do not use the fast path.
- **On routes** a tag is a number in OSPF, IS-IS and RIP, and a community in BGP. Set it with
  `tag` on a static route or a BGP neighbor. `redistribute-tag`, `accept-tag`
  and `announce-tag` choose routes by it. A neighbor chooses the communities it
  sends, so combine `accept-tag` with `accept` for neighbors you do not run.

`show connections tag voice` lists what has a tag, and `test policy` tells which
rule set it.

See also
[Zones, objects and policies](policies.md) and [Routing](routing.md).
