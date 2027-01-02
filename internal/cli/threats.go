package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showThreatFeeds(ctx context.Context) error {
	var s []api.ThreatFeed
	r, err := c.Client.GetThreatFeeds(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	for i, f := range s {
		if i > 0 {
			fmt.Fprintln(c.Out)
		}
		fmt.Fprintf(c.Out, "%s: %s\n  %s\n  Updated every %s\n  %s\n  Terms: %s\n", f.Name, f.Title, f.Description,
			time.Duration(f.UpdateMinutes)*time.Minute, f.Credit, f.Terms)
	}
	return nil
}

func (c *CLI) showThreats(ctx context.Context) error {
	var s api.ThreatStatus
	r, err := c.Client.GetThreatStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if !s.Active {
		fmt.Fprintln(c.Out, "Off. The running configuration does not block lists")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "LIST\tENTRIES\tPACKETS FROM IT\tPACKETS TO IT\tUPDATED")
		for _, l := range s.Lists {
			at := "-"
			if l.Updated != nil {
				at = stamp(*l.Updated)
			}
			if l.Error != nil {
				at += ", last download failed: " + *l.Error
			}
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%s\n", l.Name, l.Entries, l.PacketsIn, l.PacketsOut, at)
		}
	})
	fmt.Fprintln(c.Out, "\nPackets were stopped in the last seven days.")
	if len(s.Devices) > 0 {
		fmt.Fprintln(c.Out, "\nDevices inside that tried to reach a listed address. Check them:")
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "DEVICE\tATTEMPTS\tLAST\tDESTINATION\tLIST")
			for _, d := range s.Devices {
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", d.Address, d.Attempts, stamp(d.Last), d.Destination, d.List)
			}
		})
	}
	for _, p := range s.Ports {
		if p.Early {
			fmt.Fprintf(c.Out, "\nPort %s: the network card drops listed senders\n", p.Name)
		} else {
			fmt.Fprintf(c.Out, "\nPort %s: the firewall rules drop listed senders. %s\n", p.Name, or(p.Reason, ""))
		}
	}
	return nil
}
