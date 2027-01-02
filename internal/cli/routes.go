package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// tables offers the names of routing tables.
func (c *CLI) tables() []Option {
	return append([]Option{{"main", "The main routing table"}}, c.entryNames(schema.Root.ByJSON("vrfs"), c.tree())...)
}

func (c *CLI) routeArgs(ws []string) []Option {
	switch {
	case len(ws) == 0:
		return append(append(c.tables(), Option{"to", "The route that an address takes"}), searchOptions...)
	case ws[0] != "to":
		return searchOptions
	case len(ws) == 1:
		return []Option{{"<address>", "Such as 192.0.2.7"}}
	case len(ws) == 2:
		return []Option{{"table", "In the table of a VRF instead of the main one"}}
	case len(ws) == 3 && ws[2] == "table":
		return c.tables()
	}
	return nil
}

func (c *CLI) showRoutes(ctx context.Context, ws []string) error {
	if arg(ws, 0) == "to" {
		return c.showRouteTo(ctx, ws[1:])
	}
	var q api.GetRoutesParams
	if len(ws) > 0 {
		for _, t := range c.tables() {
			if t.Word == ws[0] {
				q.Table, ws = &ws[0], ws[1:]
				break
			}
		}
	}
	q.Search, q.Sort = searchText(ws)
	var s api.RouteTable
	r, err := c.Client.GetRoutes(ctx, &q)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.routes(s.Routes)
	if s.Total > len(s.Routes) {
		fmt.Fprintf(c.Out, "%d more routes are not shown.\n", s.Total-len(s.Routes))
	}
	if !s.Complete {
		fmt.Fprintln(c.Out, "With this many routes, candidates of routing protocols are not listed. To see them, use: show routes to ADDRESS")
	}
	return nil
}

func (c *CLI) showRouteTo(ctx context.Context, ws []string) error {
	if len(ws) != 1 && (len(ws) != 3 || ws[1] != "table") {
		return errors.New("use: show routes to ADDRESS [table VRF]")
	}
	q := api.FindRouteParams{Address: ws[0]}
	if len(ws) == 3 {
		q.Table = &ws[2]
	}
	var f api.RouteFound
	r, err := c.Client.FindRoute(ctx, &q)
	if err := read(r, err, &f); err != nil {
		return err
	}
	switch {
	case f.Result == api.RouteFoundResultLocal:
		fmt.Fprintln(c.Out, ws[0], "is an address of the firewall itself.")
	case f.Route == nil:
		fmt.Fprintln(c.Out, "No route leads to", ws[0]+".")
	default:
		c.routes(append([]api.RouteStatus{*f.Route}, f.Candidates...))
		if len(ws) == 3 && f.Route.Table != ws[2] {
			fmt.Fprintf(c.Out, "The table %s has no route for it, so the table %s decides.\n", ws[2], f.Route.Table)
		}
		fmt.Fprintln(c.Out, "Policies and SD-WAN can send traffic another way. To include policies, use: test policy")
	}
	return nil
}

func (c *CLI) routes(rs []api.RouteStatus) {
	number := func(n *int) string {
		if n == nil {
			return "-"
		}
		return strconv.Itoa(*n)
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "TABLE\tNETWORK\tFROM\tDISTANCE\tMETRIC\tNEXT ROUTER\tINTERFACE\tAGE\tSTATE")
		for _, x := range rs {
			state, age := "used", "-"
			if !x.Used {
				state = "down"
				for _, h := range x.Hops {
					if h.Active {
						state = "candidate"
					}
				}
			}
			if x.AgeSeconds != nil {
				age = (time.Duration(*x.AgeSeconds) * time.Second).String()
			}
			for i, h := range append(x.Hops, api.RouteHop{})[:max(1, len(x.Hops))] {
				iface := or(h.Interface, "-")
				if !h.Active && model.Str(h.Interface) != "" {
					iface += " (down)"
				}
				if i == 0 {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Table, x.Destination, x.Protocol, number(x.Distance), number(x.Metric), or(h.Gateway, "-"), iface, age, state)
				} else {
					fmt.Fprintf(w, "\t\t\t\t\t%s\t%s\n", or(h.Gateway, "-"), iface)
				}
			}
		}
	})
}
