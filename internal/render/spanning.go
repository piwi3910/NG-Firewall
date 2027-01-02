package render

import (
	"encoding/json"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/spanning"
)

// SpanningFile tells kvguard-stp which bridges to keep free of loops.
const SpanningFile = GeneratedDir + "/spanning-tree.json"

// SpanningUnit runs on both members of a cluster, because the bridges of both forward.
const SpanningUnit = "kvguard-stp.service"

func spanningBridges(c model.Config) []spanning.Bridge {
	var out []spanning.Bridge
	for _, i := range c.Interfaces {
		protocol := model.SpanningProtocol(c, i)
		if protocol == api.SpanningTreeProtocolOff || model.InterfaceOff(c, i.Name) {
			continue
		}
		var t api.SpanningTree
		if i.SpanningTree != nil {
			t = *i.SpanningTree
		}
		b := spanning.Bridge{Name: i.Name, Protocol: string(protocol), Priority: model.SpanningPriority, Ports: []spanning.Port{}}
		if t.Priority != nil {
			b.Priority = *t.Priority
		}
		for _, m := range model.List(i.Members) {
			p := spanning.Port{Name: m, Edge: slices.Contains(model.List(t.EdgePorts), m), Guard: slices.Contains(model.List(t.BpduGuard), m),
				NoRoot: slices.Contains(model.List(t.RootGuard), m), Off: model.InterfaceOff(c, m)}
			if o, ok := model.FindInterface(c, m); ok && model.IsEvpn(o) {
				// EVPN has no loops of its own, and each site keeps a tree of its own.
				p.Edge, p.Silent = true, true
			}
			b.Ports = append(b.Ports, p)
		}
		out = append(out, b)
	}
	return out
}

func spanningTree(r *Rendered, c model.Config, _ objects.Contents) {
	bridges := spanningBridges(c)
	if len(bridges) == 0 {
		return
	}
	b, _ := json.MarshalIndent(bridges, "", "  ")
	r.Files[SpanningFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: SpanningUnit, Files: []string{SpanningFile}, Reload: true})
}
