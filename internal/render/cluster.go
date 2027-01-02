package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// The failover service of a cluster. It reads ClusterFile again by itself, so
// that a change does not move addresses.
const (
	ClusterUnit = "kvguard-cluster.service"
	ClusterFile = GeneratedDir + "/cluster.json"
)

// ClusterPlan tells the failover service what each member serves. It is the
// same on all members.
type ClusterPlan struct {
	Link     string          `json:"link"`
	Secret   string          `json:"secret"`
	Failback bool            `json:"failback"`
	Members  []ClusterMember `json:"members"`
	// Heartbeat are the interfaces besides the link where members look for each
	// other, so that a broken cable does not make both work.
	Heartbeat []string           `json:"heartbeat"`
	Ifaces    []ClusterInterface `json:"interfaces"`
	Routes    []ClusterRoute     `json:"routes"`
	// Bridges join several ports. The other member joins the same ones, so only
	// a spanning tree keeps packets from going round.
	Bridges []string `json:"bridges,omitempty"`
}

// ClusterMember is a member and the network ports its work needs.
type ClusterMember struct {
	Name  string   `json:"name"`
	Key   string   `json:"key"`
	Ports []string `json:"ports"`
}

// ClusterInterface is an interface that moves between members.
type ClusterInterface struct {
	Name  string `json:"name"`
	Owner int    `json:"owner"`
	// Via is the number of the VLAN on the link that leads to this interface.
	Via       int              `json:"via"`
	Addresses []ClusterAddress `json:"addresses,omitempty"`
	// Outside says that a provider gives this interface its address and route.
	Outside bool `json:"outside,omitempty"`
	// Table is the routing table of the VRF of this interface. The first member
	// serves all of these, because the link knows nothing of VRFs.
	Table int `json:"table,omitempty"`
}

// ClusterAddress is an address with prefix length and the member it belongs to.
type ClusterAddress struct {
	Address string `json:"address"`
	Owner   int    `json:"owner"`
}

// ClusterRoute is a route of the configuration.
type ClusterRoute struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Interface   string `json:"interface"`
	Metric      *int   `json:"metric,omitempty"`
	Table       int    `json:"table,omitempty"`  // of a VRF or a policy route
	Source      string `json:"source,omitempty"` // for what the firewall itself sends
	// Across says that only the member that does not serve the interface needs
	// this route. On the other one it comes with the connection.
	Across bool `json:"across,omitempty"`
}

// ClusterDevice is the VLAN on the link that leads to interface number i.
func ClusterDevice(i int) string { return fmt.Sprint(model.ClusterDevice, i) }

// viaLink maps each interface that can move to its VLAN on the link.
func viaLink(c model.Config) map[string]string {
	out := map[string]string{}
	if !model.Clustered(c) {
		return out
	}
	for n, i := range c.Interfaces {
		if i.Name != model.Str(model.Cluster(c).Link) {
			out[i.Name] = ClusterDevice(n + 1)
		}
	}
	return out
}

func cluster(r *Rendered, c model.Config, contents objects.Contents) {
	if model.Clustered(c) {
		r.Files[ClusterFile] = ClusterPlanFile(c, contents)
		r.Units = append(r.Units, Unit{Name: ClusterUnit})
	}
}

// ClusterPlanFile is the content of ClusterFile. c must be the configuration of
// the cluster, not what one member makes of it.
func ClusterPlanFile(c model.Config, contents objects.Contents) File {
	c = model.WithOverlay(c)
	x := model.Cluster(c)
	p := ClusterPlan{Link: model.Str(x.Link), Secret: model.Str(x.Secret), Failback: model.ClusterFailback(c), Heartbeat: []string{}, Routes: []ClusterRoute{}}
	for _, m := range model.List(x.Members) {
		p.Members = append(p.Members, ClusterMember{Name: m.Name, Key: model.Str(m.Key), Ports: []string{}})
	}
	byName := map[string]api.Interface{}
	zoned := map[string]bool{}
	vrfOf := model.VrfOf(c)
	for _, i := range c.Interfaces {
		byName[i.Name] = i
	}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			zoned[i] = true
		}
	}
	for n, i := range c.Interfaces {
		if i.Name == p.Link || model.InterfaceOff(c, i.Name) {
			continue
		}
		owner := model.ClusterOwner(c, i.Name)
		if i.Type == api.InterfaceTypeBridge && len(model.List(i.Members)) > 1 {
			p.Bridges = append(p.Bridges, i.Name)
		}
		e := ClusterInterface{Name: i.Name, Owner: owner, Via: n + 1, Outside: model.FromProvider(i)}
		if v := vrfOf[i.Name]; v != "" {
			e.Table = model.VrfTable(v)
		}
		owners := map[int]bool{owner: true}
		for _, a := range model.List(i.Addresses) {
			o := model.ClusterAddressOwner(c, i.Name, a)
			owners[o] = true
			e.Addresses = append(e.Addresses, ClusterAddress{a, o})
		}
		p.Ifaces = append(p.Ifaces, e)
		if len(e.Addresses) > 0 {
			p.Heartbeat = append(p.Heartbeat, i.Name)
		}
		if port := carrierOf(byName, i.Name); port != "" && zoned[i.Name] {
			for o := range owners {
				if m := &p.Members[o]; !slices.Contains(m.Ports, port) {
					m.Ports = append(m.Ports, port)
				}
			}
		}
	}
	routes := routesByInterface(c, contents)
	for _, i := range c.Interfaces { // in a fixed order
		if model.InterfaceOff(c, i.Name) {
			continue
		}
		for _, rt := range routes[i.Name] {
			x := ClusterRoute{Destination: rt.dst.String(), Interface: i.Name, Metric: rt.metric, Source: tunnelSource(c, i, rt.dst)}
			if rt.gw.IsValid() {
				x.Gateway = rt.gw.String()
			}
			if v := vrfOf[i.Name]; v != "" {
				x.Table = model.VrfTable(v)
			}
			p.Routes = append(p.Routes, x)
		}
		if model.Joined(i.Type) {
			given := tailscaleNetworks
			if i.Type == api.InterfaceTypeZerotier {
				given = model.List(model.Zerotier(i).Networks)
			}
			for _, d := range given {
				p.Routes = append(p.Routes, ClusterRoute{Destination: d, Interface: i.Name, Across: true})
			}
		}
	}
	p.Routes = append(p.Routes, wayPlan(c)...)
	// The member that serves the lines finds the best one itself. The other one
	// only has to get to that member.
	if l := model.DefaultLines(c); len(l) > 0 {
		for _, d := range []string{"0.0.0.0/0", "::/0"} {
			p.Routes = append(p.Routes, ClusterRoute{Destination: d, Interface: l[0].Interface, Metric: model.Ptr(100_000), Across: true})
		}
	}
	b, err := json.MarshalIndent(p, "", " ")
	if err != nil {
		panic(err)
	}
	return File{Content: string(b) + "\n", Mode: 0o600}
}

// tailscaleNetworks have the addresses of all Tailscale devices.
var tailscaleNetworks = []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}

// carrierOf follows a VLAN or a PPPoE connection to what carries it.
func carrierOf(all map[string]api.Interface, name string) string {
	for range all {
		i := all[name]
		switch i.Type {
		case api.InterfaceTypeEthernet, api.InterfaceTypeWifi, api.InterfaceTypeBridge, api.InterfaceTypeBond:
			return name
		case api.InterfaceTypeVlan, api.InterfaceTypePppoe:
			name = model.Str(i.Parent)
		default:
			return ""
		}
	}
	return ""
}

func clusterInput(c model.Config) []string {
	if !model.Clustered(c) {
		return nil
	}
	link := model.Str(model.Cluster(c).Link)
	return []string{
		fmt.Sprintf("ip6 saddr fe80::/10 ip6 daddr %s udp dport %d accept", model.ClusterGroup, model.ClusterHeartbeatPort),
		fmt.Sprintf(`iifname "%s" ip saddr %s tcp dport { 22, %d } accept`, link, model.ClusterNet4, model.ClusterSyncPort),
		fmt.Sprintf(`iifname "%s" ip saddr %s udp dport %d accept`, link, model.ClusterNet4, model.ClusterStatePort),
		fmt.Sprintf(`iifname "%s" ip saddr %s icmp type echo-request accept`, link, model.ClusterNet4),
	}
}

// trustLink lets packets from the other member skip the check of their sender.
// That member made this check when they arrived. Answers to what this member
// sends itself come over the link without a VLAN.
func (n *nft) trustLink() {
	if len(n.via) > 0 {
		n.line(`    iifname { "%s*", "%s" } accept`, model.ClusterDevice, model.Str(model.Cluster(n.c).Link))
	}
}

// fromLink accepts what the other member allowed already. The VLAN a packet
// comes through says which interface it was allowed to, so it goes nowhere else.
func (n *nft) fromLink() {
	if len(n.via) == 0 {
		return
	}
	var ok []string
	for _, i := range n.c.Interfaces {
		if d := n.via[i.Name]; d != "" {
			ok = append(ok, fmt.Sprintf(`"%s" . "%s"`, d, i.Name))
		}
	}
	// The other member can take over a connection only from the one that has
	// the outer address, so the first half of the way is not announced to it.
	n.line(`    oifname "%s*" ct state new ct event set 0x0`, model.ClusterDevice)
	n.line("    iifname . oifname { %s } accept", strings.Join(ok, ", "))
	// What the other member sends itself may leave over any line.
	n.line(`    iifname "%s*" ip saddr %s accept`, model.ClusterDevice, model.ClusterNet4)
	n.line(`    iifname "%s*" ip6 saddr %s accept`, model.ClusterDevice, model.ClusterNet6)
}

// notAcross keeps what crosses the link out of the fast path. That cannot send
// IPv4 to a neighbour with an IPv6 address, which is how the link is used.
func (n *nft) notAcross() string {
	if len(n.via) == 0 {
		return ""
	}
	return fmt.Sprintf(`iifname != "%[1]s*" oifname != "%[1]s*" `, model.ClusterDevice)
}

// outOf lists the interfaces as destinations, on this member or the other.
func (n *nft) outOf(ifaces []string) []string {
	out := slices.Clone(ifaces)
	for _, i := range ifaces {
		if d := n.via[i]; d != "" {
			out = append(out, d)
		}
	}
	return out
}

// memberNat hides the addresses that the members have on the link, which mean
// nothing to others.
func (n *nft) memberNat() {
	if len(n.via) > 0 {
		n.line(`    iifname "%s*" ip saddr %s masquerade`, model.ClusterDevice, model.ClusterNet4)
		n.line(`    iifname "%s*" ip6 saddr %s masquerade`, model.ClusterDevice, model.ClusterNet6)
	}
}

// linkSources matches traffic from a zone that the other member took in. Only
// the address of the sender still says where it is from.
func (n *nft) linkSources(from api.Zone, to []string) string {
	var via []string
	for _, i := range to {
		if d := n.via[i]; d != "" {
			via = append(via, d)
		}
	}
	var nets []ipset.Range
	routes := routesByInterface(n.c, n.contents)
	for _, i := range n.c.Interfaces {
		if !slices.Contains(from.Interfaces, i.Name) {
			continue
		}
		for _, a := range model.List(i.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				nets = append(nets, ipset.FromPrefix(p.Masked()))
			}
		}
		for _, r := range routes[i.Name] {
			if r.dst.Addr().Is4() && r.dst.Bits() > 0 {
				nets = append(nets, ipset.FromPrefix(r.dst))
			}
		}
	}
	if len(via) == 0 || len(nets) == 0 {
		return ""
	}
	return fmt.Sprintf("iifname %s ip saddr { %s } ", quoted(via), elements(ipset.Merge(nets)))
}
