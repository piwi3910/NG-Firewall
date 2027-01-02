package cli

import (
	"context"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showTenants(ctx context.Context) error {
	var all []api.TenantRestrictionStatus
	r, err := c.Client.GetTenantRestrictionStatus(ctx)
	if err := read(r, err, &all); err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Fprintln(c.Out, "No tenant restrictions. To add one: set tenant-restriction NAME service google tenant example.com")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "RESTRICTION\tSERVICE\tSTATE\tREASON")
		for _, t := range all {
			for _, s := range t.Services {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.Name, s.Service, s.State, or(s.Reason, ""))
			}
		}
	})
	first := true
	for _, t := range all {
		for _, s := range t.Services {
			for _, d := range s.Devices {
				if first {
					fmt.Fprintln(c.Out, "\nNot decrypted, so not restricted:")
					first = false
				}
				fmt.Fprintf(c.Out, "  %s, %s for %s until %s: %s\n", t.Name, learnedHost(d), or(d.Source, "all devices"), stamp(d.Until), d.Reason)
			}
		}
	}
	return nil
}
