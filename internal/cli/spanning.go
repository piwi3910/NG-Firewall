package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) showSpanningTree(ctx context.Context) error {
	var s []api.SpanningTreeStatus
	r, err := c.Client.GetSpanningTree(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s) == 0 {
		fmt.Fprintln(c.Out, "No bridge has a spanning tree.")
		return nil
	}
	for n, b := range s {
		if n > 0 {
			fmt.Fprintln(c.Out)
		}
		c.table(func(w io.Writer) {
			line := func(k string, v any) { fmt.Fprintf(w, "%s\t%v\n", k, v) }
			line("Bridge", b.Bridge)
			line("Protocol", b.Protocol)
			if b.Error != nil {
				line("Problem", *b.Error)
			}
			if b.BridgeId != nil {
				line("Bridge ID", *b.BridgeId)
			}
			if b.Root {
				line("Root bridge", "this firewall")
			} else if b.RootId != nil {
				line("Root bridge", fmt.Sprintf("%s through %s, cost %d", *b.RootId, or(b.RootPort, "-"), model.Int(b.RootCost)))
			}
			if b.LastChange != nil {
				line("Topology changes", fmt.Sprintf("%d, the last at %s from %s", model.Int(b.TopologyChanges), stamp(*b.LastChange), or(b.LastChangePort, "-")))
			}
		})
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "PORT\tROLE\tSTATE\tCOST\tNEIGHBOR\tDESIGNATED BRIDGE\tBPDUS IN\tBPDUS OUT")
			for _, p := range b.Ports {
				state, neighbor, cost := string(p.State), "-", "-"
				if p.Until != nil {
					state += " until " + stamp(*p.Until)
				}
				if p.Edge {
					neighbor = "edge"
				} else if p.Neighbor != nil {
					neighbor = string(*p.Neighbor)
				}
				if p.Cost != nil {
					cost = fmt.Sprint(*p.Cost)
				}
				var in, out int64
				if p.BpdusReceived != nil && p.BpdusSent != nil {
					in, out = *p.BpdusReceived, *p.BpdusSent
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n", p.Name, p.Role, state, cost, neighbor, or(p.DesignatedBridge, "-"), in, out)
			}
		})
	}
	return nil
}
