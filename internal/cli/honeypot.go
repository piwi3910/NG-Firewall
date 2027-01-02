package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func (c *CLI) trapped(ctx context.Context) (api.HoneypotStatus, error) {
	var s api.HoneypotStatus
	r, err := c.Client.GetHoneypot(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showHoneypot(ctx context.Context, sender string) error {
	s, err := c.trapped(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "The honeypot is off. Turn it on with: set decoy enabled address <address>")
	} else if !s.Answers {
		fmt.Fprintln(c.Out, "The honeypot is on, but does not answer. The log says why")
	}
	if sender != "" {
		i := slices.IndexFunc(s.Senders, func(x api.HoneypotSender) bool {
			return x.Address == sender || or(x.Mac, "") == strings.ToLower(sender)
		})
		if i < 0 {
			return fmt.Errorf("%s did not connect to the honeypot", sender)
		}
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "DECOY\tPORT\tSERVICE\tHITS\tFIRST\tLAST\tTRIED")
			for _, h := range s.Senders[i].Hits {
				fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\t%s\t%s\n", h.Decoy, h.Port, h.Service, h.Count, stamp(h.First), stamp(h.Last), strings.Join(h.Tried, "; "))
			}
		})
		return nil
	}
	if len(s.Senders) == 0 {
		fmt.Fprintln(c.Out, "Nobody connected to the honeypot in the last 30 days")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SENDER\tNAME\tMAC\tZONE\tHITS\tFIRST\tLAST\tSERVICES")
		for _, x := range s.Senders {
			var services []string
			for _, h := range x.Hits {
				if !slices.Contains(services, h.Service) {
					services = append(services, h.Service)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", x.Address, or(x.Name, "-"), or(x.Mac, "-"), or(x.Zone, "-"), x.Count, stamp(x.First), stamp(x.Last), strings.Join(services, ", "))
		}
	})
	return nil
}

func (c *CLI) honeypot(ctx context.Context, ws []string) error {
	if _, err := conf.Pick(arg(ws, 0), []string{"forget"}); err != nil || len(ws) != 2 {
		return errors.New("use: honeypot forget <sender>")
	}
	r, err := c.Client.ForgetHoneypotSender(ctx, ws[1])
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "The sender is forgotten")
	return nil
}

func honeypotSenders(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	if s, err := c.trapped(context.Background()); err == nil {
		for _, x := range s.Senders {
			out = append(out, Option{x.Address, or(x.Name, or(x.Mac, "Connected to the honeypot"))})
		}
	}
	return out
}
