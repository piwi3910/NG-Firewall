package controllers

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// kindOf reads what equipment says it can do. Empty is for a device that is no
// part of the network itself, or that does not tell.
func kindOf(capabilities string) api.ControllerEquipmentKind {
	s := strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "").Replace(capabilities))
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
	}
	switch {
	case has("wlan", "accesspoint"):
		return api.ControllerEquipmentKindAccessPoint
	case has("telephone", "phone"):
		return "" // it often has a port for a computer, but is no switch to people
	case has("bridge", "switch"):
		return api.ControllerEquipmentKindSwitch
	case has("router"):
		return api.ControllerEquipmentKindGateway
	}
	return ""
}

// KindOf is kindOf for the words of LLDP.
func KindOf(capabilities []string) api.ControllerEquipmentKind {
	return kindOf(strings.Join(capabilities, " "))
}

// Named is what one controller tells.
type Named struct {
	Controller string
	Facts
}

// All gives the facts of every controller, in the order of their names.
func (m *Manager) All() []Named {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Named
	for n, e := range m.entries {
		out = append(out, Named{n, e.facts})
	}
	slices.SortFunc(out, func(a, b Named) int { return strings.Compare(a.Controller, b.Controller) })
	return out
}

// Root is a physical port of the firewall.
type Root struct {
	Port       string
	MACs       []string       // of the port and of the interfaces on it
	Networks   []netip.Prefix // of those interfaces
	Neighbours []Neighbour    // Equipment and Port are empty
}

// Node is equipment in its place, seen from the firewall.
type Node struct {
	ID         string // the hardware address, if it is known
	Controller string // empty if only LLDP tells about it
	Equipment
	// Root is the port of the firewall that leads here. Empty if that is not
	// known. Sure is false when only the address says so.
	Root    string
	Sure    bool
	Devices []string // the hardware addresses of what is connected to it
}

type end struct {
	id, port string
}
type cable struct {
	a, b     end
	wireless bool
}

// Topology puts together what all controllers and LLDP tell. The result starts
// at the firewall, whatever a controller thinks is the top: each node names the
// one on the way to the firewall, and comes after it. hostname is how the
// firewall calls itself in LLDP.
func Topology(all []Named, roots []Root, hostname string) []Node {
	var nodes []*Node
	find := func(mac, name string) *Node {
		if mac != "" {
			for _, n := range nodes {
				if n.ID == mac {
					return n
				}
			}
		}
		var found *Node
		for _, n := range nodes {
			if name != "" && strings.EqualFold(n.Name, name) {
				if found != nil {
					return nil // two with one name
				}
				found = n
			}
		}
		return found
	}
	own := map[string]int{}
	for i, r := range roots {
		for _, m := range r.MACs {
			if _, ok := own[m]; !ok {
				own[m] = i
			}
		}
	}
	// How many devices a port sees tells how near it is to each.
	crowd, clients := map[end]int{}, map[string][]Client{}
	for _, f := range all {
		for _, e := range f.Equipment {
			if e.MAC == "" || find(e.MAC, "") != nil {
				continue
			}
			nodes = append(nodes, &Node{ID: e.MAC, Controller: f.Controller, Equipment: e})
		}
	}
	for _, f := range all {
		for _, c := range f.Clients {
			if c.MAC == "" || find(c.Equipment, "") == nil {
				continue
			}
			clients[c.MAC] = append(clients[c.MAC], c)
			if c.Wifi == "" {
				crowd[end{c.Equipment, c.Port}]++
			}
		}
	}
	nearest := func(mac string) (Client, bool) {
		best, least, ok := Client{}, 0, false
		for _, c := range clients[mac] {
			n := crowd[end{c.Equipment, c.Port}]
			if c.Wifi != "" {
				n = 0
			} else if c.Port == "" {
				n = 1 << 20 // it only says somewhere at this switch
			}
			if !ok || n < least {
				best, least, ok = c, n, true
			}
		}
		return best, ok
	}

	var cables []cable
	connect := func(a, b end, wireless bool) {
		if a.id == b.id || a.id == "" || b.id == "" {
			return
		}
		for i := range cables {
			c := &cables[i]
			x, y := a, b
			if c.a.id == y.id && c.b.id == x.id {
				x, y = y, x
			}
			if c.a.id == x.id && c.b.id == y.id {
				// The first to tell a port is right, and two cables count as one.
				if c.a.port == "" && c.b.port == "" || c.a.port == x.port || c.b.port == y.port {
					c.a.port, c.b.port = cmp.Or(c.a.port, x.port), cmp.Or(c.b.port, y.port)
				}
				return
			}
		}
		cables = append(cables, cable{a, b, wireless})
	}
	type start struct {
		root int
		at   end
	}
	var starts []start
	// strange makes a node of something that no controller knows.
	strange := func(n Neighbour, kind api.ControllerEquipmentKind) *Node {
		id := cmp.Or(n.MAC, n.Name)
		if id == "" {
			return nil
		}
		x := &Node{ID: id, Equipment: Equipment{MAC: n.MAC, Name: cmp.Or(n.Name, n.MAC), Model: n.Model, Kind: kind, Up: true}}
		nodes = append(nodes, x)
		return x
	}
	for i, r := range roots {
		for _, n := range r.Neighbours {
			x := find(n.MAC, n.Name)
			if x == nil && n.Kind != "" {
				x = strange(n, n.Kind)
			}
			if x != nil {
				starts = append(starts, start{i, end{x.ID, n.FarPort}})
			}
		}
	}
	for _, f := range all {
		for _, e := range f.Equipment {
			if e.Above != "" && find(e.Above, "") != nil {
				connect(end{e.Above, e.AbovePort}, end{e.MAC, e.Port}, e.Wireless)
			}
		}
	}
	for _, f := range all {
		for _, n := range f.Neighbours {
			i, ok := own[n.MAC]
			if !ok && n.MAC == "" && hostname != "" && strings.EqualFold(n.Name, hostname) {
				i = slices.IndexFunc(roots, func(r Root) bool { return r.Port == n.FarPort })
				if ok = true; i < 0 {
					continue // the devices at its ports tell where it is
				}
			}
			if ok {
				starts = append(starts, start{i, end{n.Equipment, n.Port}})
				continue
			}
			x := find(n.MAC, n.Name)
			if x == nil {
				kind := n.Kind
				// Several devices at one port take a switch, known or not.
				if kind == "" && n.MAC != "" && n.Port != "" && crowd[end{n.Equipment, n.Port}] > 1 {
					kind = api.ControllerEquipmentKindOther
				}
				if kind == "" {
					continue
				}
				x = strange(n, kind)
			}
			if x != nil {
				connect(end{n.Equipment, n.Port}, end{x.ID, n.FarPort}, false)
			}
		}
	}
	// A switch also sees other switches among the devices at its ports.
	linked := func(id string) bool {
		return slices.ContainsFunc(cables, func(c cable) bool { return c.a.id == id || c.b.id == id })
	}
	for _, n := range slices.Clone(nodes) {
		if linked(n.ID) {
			continue
		}
		if c, ok := nearest(n.ID); ok {
			b := end{id: n.ID}
			for _, back := range clients[c.Equipment] {
				if back.Equipment == n.ID {
					b.port = back.Port
				}
			}
			connect(end{c.Equipment, c.Port}, b, c.Wifi != "")
		}
	}
	// Where the firewall itself is. The MAC of the port comes first.
	for i, r := range roots {
		if slices.ContainsFunc(starts, func(s start) bool { return s.root == i }) {
			continue
		}
		for _, m := range r.MACs {
			if c, ok := nearest(m); ok && own[m] == i {
				starts = append(starts, start{i, end{c.Equipment, c.Port}})
				break
			}
		}
	}

	var out []*Node
	placed := map[string]bool{}
	walk := func(from *Node) {
		placed[from.ID] = true
		out = append(out, from)
		for k := len(out) - 1; k < len(out); k++ {
			at := out[k]
			for _, c := range cables {
				near, far := c.a, c.b
				if far.id == at.ID {
					near, far = far, near
				}
				if near.id != at.ID || placed[far.id] {
					continue
				}
				n := find(far.id, "")
				placed[n.ID] = true
				n.Above, n.AbovePort, n.Port, n.Wireless, n.Root, n.Sure = at.ID, near.port, far.port, c.wireless, at.Root, at.Sure
				out = append(out, n)
			}
		}
	}
	// What is above is known from here on only by the walk.
	tops := map[string]bool{}
	for _, n := range nodes {
		tops[n.ID] = n.Above == ""
		n.Above, n.AbovePort, n.Port, n.Wireless = "", "", "", false
	}
	for _, s := range starts {
		if n := find(s.at.id, ""); n != nil && !placed[n.ID] {
			n.Root, n.Port, n.Sure = roots[s.root].Port, s.at.port, true
			walk(n)
		}
	}
	// The rest is not connected to what we know. Its address may still tell
	// the port. The top as the controller sees it comes first.
	for _, top := range []bool{true, false} {
		for _, n := range slices.Clone(nodes) {
			if placed[n.ID] || tops[n.ID] != top {
				continue
			}
			if a, err := netip.ParseAddr(n.Address); err == nil {
				for _, r := range roots {
					if slices.ContainsFunc(r.Networks, func(p netip.Prefix) bool { return p.Contains(a) }) {
						n.Root = r.Port
						break
					}
				}
			}
			walk(n)
		}
	}

	// Devices hang at the nearest port that sees them. Where that port leads to
	// other equipment, they are behind that.
	behind := func(id, port string) *Node {
		at := find(id, "")
		if port == "" {
			return at
		}
		i := slices.IndexFunc(out, func(n *Node) bool { return n.Above == at.ID && n.AbovePort == port })
		switch {
		case i >= 0:
			return out[i]
		case at.Port == port && at.Above != "":
			return find(at.Above, "")
		}
		return at
	}
	for _, mac := range slices.Sorted(maps.Keys(clients)) {
		if _, ok := own[mac]; ok || slices.ContainsFunc(nodes, func(n *Node) bool { return n.ID == mac }) {
			continue
		}
		if c, ok := nearest(mac); ok {
			port := c.Port
			if c.Wifi != "" {
				port = ""
			}
			n := behind(c.Equipment, port)
			n.Devices = append(n.Devices, mac)
		}
	}
	list := make([]Node, len(out))
	for i, n := range out {
		list[i] = *n
	}
	return list
}
