# Traffic and route tags

Tags mark traffic and routes, so that other features can act on them. A tag is on a whole connection, in both directions.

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

In the web interface, tags and tagging rules are under **Traffic tags**. See also
[Zones, objects and policies](policies.md) and [Routing](routing.md).
