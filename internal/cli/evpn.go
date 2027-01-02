package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showEvpn(ctx context.Context) error {
	var s api.EvpnStatus
	r, err := c.Client.GetEvpnStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s.Networks) == 0 {
		fmt.Fprintln(c.Out, "No networks use EVPN. Add one with: set interface <name> type vxlan mode none tunnel evpn local <address> id <number>")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "NETWORK\tINTERFACE\tTYPE\tIN\tSTATE\tFAR ENDS")
		for _, n := range s.Networks {
			state := "down"
			if n.Up {
				state = "up"
			}
			in := or(n.Vrf, "main")
			if n.Bridge != nil {
				in = *n.Bridge
			}
			ends := strings.Join(n.FarEnds, " ")
			if ends == "" {
				ends = "-"
			}
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\n", n.Id, n.Interface, n.Type, in, state, ends)
		}
	})
	if len(s.Devices) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "NETWORK\tDEVICE\tADDRESSES\tWHERE")
			for _, d := range s.Devices {
				addrs := strings.Join(d.Addresses, " ")
				if addrs == "" {
					addrs = "-"
				}
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", d.Id, d.Mac, addrs, or(d.FarEnd, "here"))
			}
		})
	}
	if s.TotalDevices > len(s.Devices) {
		fmt.Fprintf(c.Out, "%d more devices are not shown.\n", s.TotalDevices-len(s.Devices))
	}
	return nil
}
