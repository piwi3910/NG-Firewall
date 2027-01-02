package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showPortal(ctx context.Context) error {
	var s api.PortalStatus
	r, err := c.Client.GetPortalStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "The SSL VPN portal is off. Turn it on with: set portal enabled host-name <name> certificate <certificate> from <zone>")
		return nil
	}
	if !s.Running {
		fmt.Fprintln(c.Out, "FAULT: the SSL VPN portal does not answer")
	}
	fmt.Fprintf(c.Out, "Address for users: %s\n\n", or(s.Address, "-"))
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "USER\tFROM\tSERVICE\tSINCE\tUNTIL\tAPPS")
		for _, u := range s.Users {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", u.User, u.Address, or(u.Source, "-"), stamp(u.Since), stamp(u.Until), u.Apps)
		}
	})
	if len(s.Sessions) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "OPEN\tKIND\tUSER\tSINCE")
			for _, x := range s.Sessions {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", x.App, x.Kind, x.User, stamp(x.Started))
			}
		})
	}
	return nil
}
