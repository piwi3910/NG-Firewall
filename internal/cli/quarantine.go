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

var quarantineSettings = []setting{
	{word: "minutes", help: "How long. The default is the time in the settings"},
	{word: "for", help: "Why, in quotes"},
}

func (c *CLI) isolated(ctx context.Context) (api.QuarantineStatus, error) {
	var s api.QuarantineStatus
	r, err := c.Client.GetQuarantine(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showQuarantine(ctx context.Context) error {
	s, err := c.isolated(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled {
		fmt.Fprintln(c.Out, "Quarantine is off. Turn it on with: set quarantine enabled zone <zone>")
		return nil
	}
	if len(s.Devices) == 0 {
		fmt.Fprintln(c.Out, "No device is in quarantine")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tNAME\tADDRESSES\tSINCE\tUNTIL\tWHY")
		for _, d := range s.Devices {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", d.Id, or(d.Hostname, "-"), strings.Join(d.Addresses, " "), stamp(d.Since), stamp(d.Until), quarantineReason(d))
		}
	})
	return nil
}

func quarantineReason(d api.QuarantinedDevice) string {
	if d.By != nil {
		return *d.By + ": " + d.Text
	}
	return d.Text
}

func (c *CLI) quarantine(ctx context.Context, ws []string) error {
	const use = `use: quarantine add <address> [minutes 60] [for "Reason"], or quarantine release <device>`
	op, err := conf.Pick(arg(ws, 0), []string{"add", "release"})
	if err != nil || len(ws) < 2 {
		return errors.New(use)
	}
	if op == "release" {
		if len(ws) != 2 {
			return errors.New(use)
		}
		r, err := c.Client.ReleaseFromQuarantine(ctx, ws[1])
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "The device is released")
		return nil
	}
	m, err := readSettings(ws[2:], quarantineSettings)
	if err != nil {
		return err
	}
	req := api.QuarantineRequest{Address: ws[1], Text: optional(m, "for")}
	if req.Minutes, err = number(m, "minutes"); err != nil {
		return err
	}
	var d api.QuarantinedDevice
	r, err := c.Client.AddToQuarantine(ctx, req)
	if err := read(r, err, &d); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s is in quarantine until %s\n", d.Id, stamp(d.Until))
	return nil
}

func quarantineArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<address>", "IP address or hardware address of the device"}}
	}
	return settingOptions(quarantineSettings)(c, ws[1:])
}

func quarantined(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	if s, err := c.isolated(context.Background()); err == nil {
		for _, d := range s.Devices {
			out = append(out, Option{d.Id, or(d.Hostname, d.Text)})
		}
	}
	return out
}
