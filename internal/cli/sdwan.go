package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) showSdwan(ctx context.Context) error {
	var s api.SdwanStatus
	r, err := c.Client.GetSdwanStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if s.PublicKey != nil {
		fmt.Fprintf(c.Out, "Public key of this site: %s\n", *s.PublicKey)
	}
	if s.Error != nil {
		fmt.Fprintf(c.Out, "PROBLEM: %s\n", *s.Error)
	}
	if len(s.Lines) == 0 {
		fmt.Fprintln(c.Out, "No lines. Add one with: set sdwan line <name> interface <interface>")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "LINE\tSTATE\tLATENCY\tJITTER\tLOSS\tSINCE")
		for _, l := range s.Lines {
			fmt.Fprintf(w, "%s\t%s\n", l.Name, measure(l.Measure))
		}
	})
	if len(s.Tunnels) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "SITE\tLINE\tTHEIR LINE\tSTATE\tLATENCY\tJITTER\tLOSS\tSINCE")
			for _, t := range s.Tunnels {
				fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", t.Site, t.Line, t.RemoteLine, measure(t.Measure))
			}
		})
	}
	if len(s.Choices) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "POLICY\tSTEERING RULE\tTO\tUSES\tQUALITY")
			for _, x := range s.Choices {
				uses, quality := strings.Join(x.Ways, ", "), "good enough"
				if uses == "" {
					uses, quality = "nothing, not reachable", "-"
					if x.To == "internet" {
						uses = "the routing table"
					}
				} else if !x.GoodEnough {
					quality = "NOT MET"
				}
				policy := or(x.PolicyRoute, "(others)")
				if x.PolicyRoute == nil && x.Steering != nil {
					policy = "(by tag)"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", policy, or(x.Steering, "-"), x.To, uses, quality)
			}
		})
	}
	return nil
}

func measure(m api.SdwanMeasure) string {
	number := func(v *float64, unit string) string {
		if v == nil {
			return "-"
		}
		return fmt.Sprintf("%.1f %s", *v, unit)
	}
	since := "-"
	if m.Since != nil {
		since = stamp(*m.Since)
	}
	return strings.Join([]string{string(m.State), number(m.LatencyMs, "ms"), number(m.JitterMs, "ms"), number(m.LossPercent, "%"), since}, "\t")
}

func (c *CLI) showAcceleration(ctx context.Context) error {
	var s api.AccelerationStatus
	r, err := c.Client.GetAccelerationStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case !s.Enabled:
		fmt.Fprintln(c.Out, "Off. Turn it on with: set sdwan acceleration enabled")
		return nil
	case s.Reserve != nil && *s.Reserve:
		fmt.Fprintln(c.Out, "In reserve. The other member of the cluster accelerates connections")
		return nil
	case !s.Running:
		fmt.Fprintln(c.Out, "PROBLEM: not running. Connections pass without it")
	default:
		fmt.Fprintf(c.Out, "Running. %d connections open, %d since the start\n", s.Connections, s.Total)
		for _, x := range []struct {
			what string
			api.AccelerationTraffic
		}{{"Sent", s.Sent}, {"Received", s.Received}} {
			fmt.Fprintf(c.Out, "%s %.1f MB, which took %.1f MB on the line\n", x.what, float64(x.Bytes)/1e6, float64(x.OnLine)/1e6)
		}
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SITE\tACCELERATED")
		for _, x := range s.Sites {
			state := "yes"
			if !x.Ready {
				state = "no, it is off or not reachable there"
			}
			fmt.Fprintf(w, "%s\t%s\n", x.Name, state)
		}
	})
	return nil
}
