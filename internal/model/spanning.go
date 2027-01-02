package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// SpanningPriority is the worst a bridge can have, because the firewall is at the edge of a
// network: when it is the root, the traffic between two switches takes the way through it.
const SpanningPriority = 61440

// SpanningProtocol is what bridge i uses against loops, or off.
func SpanningProtocol(c Config, i api.Interface) api.SpanningTreeProtocol {
	if i.Type != api.InterfaceTypeBridge {
		return api.SpanningTreeProtocolOff
	}
	if i.SpanningTree != nil && i.SpanningTree.Protocol != nil {
		return *i.SpanningTree.Protocol
	}
	if loopsWithMember(c, i) {
		return api.SpanningTreeProtocolRstp
	}
	return api.SpanningTreeProtocolOff
}

// loopsWithMember tells whether bridge i makes a loop with the one of the other member
// of a cluster, which joins the same networks.
func loopsWithMember(c Config, i api.Interface) bool {
	return Clustered(c) && len(List(i.Members)) > 1
}

func (v *checker) spanningTree() {
	for _, i := range v.c.Interfaces {
		t := i.SpanningTree
		if t == nil {
			continue
		}
		p := func(f string) []string { return at("interfaces", i.Name, "spanningTree", f) }
		if i.Type != api.InterfaceTypeBridge {
			v.add(at("interfaces", i.Name, "spanningTree"), "Only bridges have a spanning tree")
			continue
		}
		switch protocol := SpanningProtocol(v.c, i); {
		case !slices.Contains([]api.SpanningTreeProtocol{api.SpanningTreeProtocolRstp, api.SpanningTreeProtocolStp, api.SpanningTreeProtocolOff}, protocol):
			v.add(p("protocol"), "%q is not a spanning tree protocol", protocol)
		case protocol != api.SpanningTreeProtocolOff:
		case t.Protocol != nil && loopsWithMember(v.c, i):
			v.add(p("protocol"), "Both members of the cluster join these networks, which is a loop without a spanning tree. Use rstp")
		case t.Protocol == nil:
			v.add(p("protocol"), "Choose rstp, or these settings do nothing")
		}
		if n := t.Priority; n != nil && (*n < 0 || *n > SpanningPriority || *n%4096 != 0) {
			v.add(p("priority"), "The bridge priority is a multiple of 4096 from 0 to %d", SpanningPriority)
		}
		for f, l := range map[string]*[]string{"edgePorts": t.EdgePorts, "bpduGuard": t.BpduGuard, "rootGuard": t.RootGuard} {
			for _, m := range List(l) {
				if !slices.Contains(List(i.Members), m) {
					v.add(p(f), "%s is not a member of %s", m, i.Name)
				}
			}
		}
		for _, m := range List(t.RootGuard) {
			if slices.Contains(List(t.BpduGuard), m) {
				v.add(p("rootGuard"), "%s has BPDU guard already, which lets no other bridge in at all", m)
			}
		}
	}
}
