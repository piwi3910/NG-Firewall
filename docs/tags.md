# Traffic and route tags

<!-- pictures: set interface eth0 mode static address 198.51.100.10/24; delete interface eth0 request-prefix; delete interface eth1 prefix-from; set route 0.0.0.0/0 gateway 198.51.100.1; set interface eth2 mode static address 192.168.20.1/24; set zone guest interface eth2 access dns access ping; set address phones value 192.168.1.32/28 -->

Tags mark traffic and routes, so that other features can act on them. A tag is on a whole connection, in both directions.

=== "Web interface"

    1. **Policies and objects › Traffic tags**: **Add traffic tag** for each tag.
    2. On the same page, **Add tagging rule** sets a tag as traffic arrives.
    3. Then use the tag: policies have the parts **Match tag** and **Set tag**, and speed limits have a field for tags.

    ![Tags and tagging rules](images/gui/tags/tags.png)

    ![A tagging rule](images/gui/tags/tags+phones.png)

    ![A way out for the tag](images/gui/tags/policies+calls.png)

=== "Command line"

    ```
    fw# set tag voice number 1 dscp ef
    fw# set tag partner number 2 community 65001:200
    fw# set tag bulk number 3
    fw# set tagging phones from inside source phones tag voice
    fw# set policy calls from inside tag voice action continue way-out gateway 198.51.100.1
    fw# set policy guests from guest to outside action allow set-tag bulk
    fw# set policy bulk to outside tag bulk action continue sender use address address 203.0.113.7
    fw# set routing ospf redistribute static redistribute-tag partner
    ```

- **Tagging rules** look at a connection as it arrives, before the servers and
  the way out are chosen. The first match sets the tag. They can ask for
  the priority (DSCP) that a phone or switch wrote into the packet.
- **SD-WAN** chooses lines by tag with [steering rules](sd-wan.md#steer-by-tag-and-traffic-shaper), without a policy.
- **Policies** match tags, and `set-tag` replaces the tag. That is too late to
  choose servers or the way out, but counts for the sender and speed limits.
- A tag with `dscp` writes that priority into every packet, which traffic shaping and
  other routers follow. Those connections do not use the fast path.
- **Route tag** a tag is a number in OSPF, IS-IS and RIP, and a community in BGP. Set it with
  `tag` on a static route or a BGP neighbor. `redistribute-tag`, `accept-tag`
  and `announce-tag` choose routes by it. A neighbor chooses the communities it
  sends, so combine `accept-tag` with `accept` for neighbors you do not run.

`show connections tag voice` lists what has a tag, and `test policy` tells which
rule set it.

See also
[Zones, objects and policies](policies.md) and [Routing](routing.md).

## Another number on routes

`route-number` of a tag is for other routers that use another number for it than `number`.
