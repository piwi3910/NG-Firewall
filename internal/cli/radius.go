package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showRadius(ctx context.Context) error {
	var s api.RadiusStatus
	r, err := c.Client.GetRadiusStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "The RADIUS server is off. Turn it on with: set radius enabled from <zone>")
		return nil
	}
	if !s.Running {
		fmt.Fprintln(c.Out, "FAULT: the RADIUS server does not answer")
	}
	vlan := func(n *int) string {
		if n == nil {
			return "-"
		}
		return fmt.Sprint(*n)
	}
	fmt.Fprintf(c.Out, "Name in the certificate: %s\n\n", or(s.Server, "-"))
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CONNECTED\tACCOUNT\tUSER\tTHROUGH\tVLAN\tADDRESSES\tSINCE")
		for _, x := range s.Connected {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Mac, or(x.Account, "-"), or(x.User, "-"), x.Client, vlan(x.Vlan), strings.Join(x.Addresses, " "), stamp(x.Since))
		}
	})
	if len(s.Recent) == 0 {
		return nil
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "TIME\tDEVICE\tACCOUNT\tTHROUGH\tANSWER")
		for _, x := range s.Recent[:min(len(s.Recent), 20)] {
			answer := "accepted"
			if !x.Accepted {
				answer = "refused: " + or(x.Reason, "")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", stamp(x.Time), or(x.Mac, "-"), or(x.Account, "-"), x.Client, answer)
		}
	})
	return nil
}
