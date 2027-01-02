package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
)

func (c *CLI) habits(ctx context.Context) (api.BehaviourStatus, error) {
	var s api.BehaviourStatus
	r, err := c.Client.GetBehaviour(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showBehaviour(ctx context.Context, ws []string) error {
	s, err := c.habits(ctx)
	if err != nil {
		return err
	}
	if len(ws) > 0 {
		if _, err := conf.Pick(ws[0], []string{"devices"}); err != nil {
			return err
		}
	}
	if s.Waits {
		fmt.Fprintln(c.Out, "Unusual behaviour rests because reporting is off. Turn it on with: set reporting enabled")
		return nil
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "Nobody watches for unusual behaviour. Turn it on with: set behaviour enabled")
		return nil
	}
	if len(ws) > 0 {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "DEVICE\tNAME\tKNOWN\tMOST SENT IN AN HOUR\tIN A DAY\tDEVICES IN 10 MINUTES\tCOUNTRIES")
			for _, d := range s.Devices {
				known := "yes"
				if !d.Known {
					known = fmt.Sprintf("%d of %d days", min(d.Days, s.LearnDays), s.LearnDays)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n", d.Device, or(d.Name, "-"), known, size(d.HourBytes), size(d.DayBytes), d.Contacts, strings.Join(d.Countries, " "))
			}
		})
		return nil
	}
	known := 0
	for _, d := range s.Devices {
		if d.Known {
			known++
		}
	}
	fmt.Fprintf(c.Out, "%d of %d devices are known. The others are still being learned\n", known, len(s.Devices))
	if len(s.Findings) == 0 {
		fmt.Fprintln(c.Out, "Nothing unusual in the last 30 days")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "ID\tADDRESS\tFIRST\tLAST\tWHAT")
		for _, f := range s.Findings {
			text := f.Text
			if f.Quarantined {
				text += " (in quarantine)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", f.Id, f.Address, stamp(f.First), stamp(f.Last), text)
		}
	})
	return nil
}

func (c *CLI) behaviour(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"normal", "relearn"})
	if err != nil || len(ws) != 2 {
		return errors.New("use: behaviour normal <id>, or behaviour relearn <device>")
	}
	if op == "normal" {
		r, err := c.Client.AcceptBehaviour(ctx, ws[1])
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "This counts as usual for the device from now on")
		return nil
	}
	r, err := c.Client.RelearnBehaviour(ctx, ws[1])
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "The firewall learns this device anew")
	return nil
}

func unusual(c *CLI, ws []string) []Option {
	var out []Option
	if s, err := c.habits(context.Background()); err == nil && len(ws) == 0 {
		for _, f := range s.Findings {
			out = append(out, Option{f.Id, f.Text})
		}
	}
	return out
}

func habitual(c *CLI, ws []string) []Option {
	var out []Option
	if s, err := c.habits(context.Background()); err == nil && len(ws) == 0 {
		for _, d := range s.Devices {
			out = append(out, Option{d.Device, or(d.Name, d.Address)})
		}
	}
	return out
}
