package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// balancedServers offers the load balancers, and then the servers of the chosen one.
func balancedServers(c *CLI, ws []string) []Option {
	pools := schema.Root.ByJSON("serverPools")
	switch len(ws) {
	case 0:
		return c.entryNames(pools, c.tree())
	case 1:
		l, _ := c.tree()[pools.JSON].([]any)
		for _, e := range l {
			if p, _ := e.(conf.Tree); p[pools.Key] == ws[0] {
				return c.entryNames(pools.ByJSON("servers"), p)
			}
		}
	}
	return nil
}

func (c *CLI) turnServer(ctx context.Context, ws []string) error {
	state, err := conf.Pick(arg(ws, 0), []string{"on", "drain", "off"})
	if err != nil || len(ws) != 3 {
		return errors.New("use: load-balancer on|drain|off <load balancer> <server>")
	}
	r, err := c.Client.TurnServer(ctx, ws[1], ws[2], api.ServerTurn{State: api.ServerTurnState(state)})
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, map[string]string{"on": "The server gets traffic", "drain": "The server keeps its visitors and gets no new ones", "off": "The server gets no traffic"}[state])
	return nil
}

func (c *CLI) loadBalancers(ctx context.Context) error {
	var s api.LoadBalancerStatus
	r, err := c.Client.GetLoadBalancers(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if !s.Running {
		fmt.Fprintln(c.Out, "No policy sends traffic to a load balancer")
		return nil
	}
	up := func(ok bool) string {
		if ok {
			return "up"
		}
		return "down"
	}
	num := func(n *int64) string {
		if n == nil {
			return "-"
		}
		return fmt.Sprint(*n)
	}
	fmt.Fprintln(c.Out, "Frontends")
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "FROM\tADDRESS\tMODE\tSTATE\tNOW\tPER SECOND\tTOTAL\tDENIED\tERRORS\tPOLICIES")
		for _, x := range s.Frontends {
			fmt.Fprintf(w, "%s\t%s:%d\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\n", x.Zone, or(x.Address, "*"), x.Port, x.Mode, up(x.Up), x.Connections, x.PerSecond, x.TotalConnections, x.Denied, x.Errors, strings.Join(x.Services, ", "))
		}
	})
	fmt.Fprintln(c.Out, "\nBackends and their servers")
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "POLICY\tLOAD BALANCER\tSERVER\tSTATE\tFOR\tNOW\tQUEUE\tTOTAL\tERRORS\tRESPONSE\tCHECK")
		for _, x := range s.Backends {
			fmt.Fprintf(w, "%s\t%s\t\t%s\t%s\t%d\t%s\t%d\t%s\t%s\t\n", x.Name, or(x.Pool, "-"), up(x.Up), since(x.ChangedSeconds), x.Connections, num(x.Queued), x.TotalConnections, num(x.Errors), answering(x.Times))
			for _, v := range x.Servers {
				fmt.Fprintf(w, "\t\t%s %s\t%s\t%s\t%d\t%s\t%d\t%s\t%s\t%s\n", v.Name, v.Address, v.State, since(v.ChangedSeconds), v.Connections, num(v.Queued), v.TotalConnections, num(v.Errors), answering(v.Times), or(v.Check, ""))
			}
		}
	})
	return nil
}

func since(seconds *int64) string {
	if seconds == nil {
		return "-"
	}
	d := time.Duration(*seconds) * time.Second
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return d.String()
}

func answering(t *api.ProxyTimes) string {
	if t == nil {
		return "-"
	}
	return fmt.Sprintf("%d ms", t.Response)
}
