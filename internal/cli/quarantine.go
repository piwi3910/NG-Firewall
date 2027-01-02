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

var (
	blockSettings = []setting{
		{word: "minutes", help: "Duration. The default is the one in the settings"},
		{word: "for", help: "Reason, in quotes"},
	}
	changeSettings = []setting{
		{word: "minutes", help: "Duration from now on"},
		{word: "action", help: "What the device can still reach", values: []string{"restrict", "isolate", "disconnect"}},
	}
	quarantineSettings = append([]setting{changeSettings[1]}, blockSettings...)
)

func (c *CLI) isolated(ctx context.Context) (api.QuarantineStatus, error) {
	var s api.QuarantineStatus
	r, err := c.Client.GetQuarantine(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showQuarantine(ctx context.Context, ws []string) error {
	if len(ws) > 0 {
		op, err := conf.Pick(ws[0], []string{"history", "preview"})
		if err != nil {
			return err
		}
		if op == "history" && len(ws) <= 2 {
			return c.quarantineHistory(ctx, arg(ws, 1))
		}
		if op == "preview" && len(ws) == 1 {
			return c.quarantinePreview(ctx)
		}
		return errors.New("use: show quarantine, show quarantine history [device], or show quarantine preview")
	}
	s, err := c.isolated(ctx)
	if err != nil {
		return err
	}
	switch {
	case !s.Enabled:
		fmt.Fprintln(c.Out, "Quarantine is off. Turn it on with: set quarantine enabled")
		return nil
	case s.Monitor:
		fmt.Fprintln(c.Out, "Monitor only: matching rules raise an alert and do not act")
	}
	if len(s.Waiting) > 0 {
		fmt.Fprintln(c.Out, "Waiting for approval, with: quarantine approve <device>, or quarantine decline <device>")
		c.heldDevices(s.Waiting)
		fmt.Fprintln(c.Out)
	}
	if len(s.Devices) == 0 {
		fmt.Fprintln(c.Out, "No device is in quarantine")
	} else {
		c.heldDevices(s.Devices)
	}
	if len(s.Rules) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "RULE\tMATCHES IN 7 DAYS\tDEVICES\tLAST\tUNAVAILABLE TRIGGERS")
			for _, r := range s.Rules {
				last := "-"
				if r.Last != nil {
					last = stamp(*r.Last)
				}
				off := make([]string, len(r.Unavailable))
				for i, t := range r.Unavailable {
					off[i] = string(t)
				}
				fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\n", r.Name, r.Matches, r.Devices, last, dash(strings.Join(off, " ")))
			}
		})
	}
	if len(s.Protected) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "PROTECTED\tADDRESS\tROLE")
			for _, p := range s.Protected {
				fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, p.Address, p.Role)
			}
		})
	}
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (c *CLI) heldDevices(l []api.QuarantinedDevice) {
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tNAME\tADDRESSES\tACTION\tSINCE\tUNTIL\tRULE\tWHY")
		for _, d := range l {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.Id, or(d.Hostname, "-"), strings.Join(d.Addresses, " "), d.Action, stamp(d.Since), stamp(d.Until), or(d.Rule, "-"), quarantineReason(d))
		}
	})
}

func (c *CLI) quarantineHistory(ctx context.Context, device string) error {
	p := &api.GetQuarantineHistoryParams{}
	if device != "" {
		p.Device = &device
	}
	var l []api.QuarantinePeriod
	r, err := c.Client.GetQuarantineHistory(ctx, p)
	if err := read(r, err, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "No device was in quarantine in the last 90 days")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tNAME\tACTION\tSINCE\tUNTIL\tOUTCOME\tBY\tRULE\tWHY")
		for _, d := range l {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.Device, or(d.Hostname, "-"), d.Action, stamp(d.Since), stamp(d.Until), d.Outcome, or(d.EndedBy, "-"), or(d.Rule, "-"), d.Text)
		}
	})
	return nil
}

func (c *CLI) quarantinePreview(ctx context.Context) error {
	var p api.QuarantinePreview
	r, err := c.Client.PreviewQuarantine(ctx)
	if err := read(r, err, &p); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%d detections since %s\n", p.Detections, stamp(p.Since))
	if len(p.Devices) == 0 {
		fmt.Fprintln(c.Out, "The rules in the draft would have matched no device")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tNAME\tADDRESS\tRULE\tACTION\tAPPROVAL\tTIMES\tFIRST\tLIMITED BY\tWHY")
		for _, d := range p.Devices {
			ask := "no"
			if d.Approval {
				ask = "yes"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", d.Device, or(d.Hostname, "-"), d.Address, d.Rule, d.Action, ask, d.Times, stamp(d.First), or(d.LimitedBy, "-"), d.Text)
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
	const use = `use: quarantine add <address> [action isolate] [minutes 60] [for "Reason"], quarantine change <device> [minutes 60] [action restrict], or quarantine release, approve or decline <device>`
	op, err := conf.Pick(arg(ws, 0), []string{"add", "change", "release", "approve", "decline"})
	if err != nil || len(ws) < 2 {
		return errors.New(use)
	}
	var d api.QuarantinedDevice
	switch op {
	case "release", "decline":
		if len(ws) != 2 {
			return errors.New(use)
		}
		r, err := c.Client.ReleaseFromQuarantine(ctx, ws[1])
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, map[string]string{"release": "The device is released", "decline": "Declined"}[op])
		return nil
	case "approve":
		if len(ws) != 2 {
			return errors.New(use)
		}
		r, err := c.Client.ApproveQuarantine(ctx, ws[1])
		if err := read(r, err, &d); err != nil {
			return err
		}
	case "change":
		m, err := readSettings(ws[2:], changeSettings)
		if err != nil {
			return err
		}
		if len(m) == 0 {
			return errors.New(use)
		}
		req := api.QuarantineChange{}
		if req.Minutes, err = number(m, "minutes"); err != nil {
			return err
		}
		if a := optional(m, "action"); a != nil {
			req.Action = (*api.QuarantineChangeAction)(a)
		}
		r, err := c.Client.ChangeQuarantine(ctx, ws[1], req)
		if err := read(r, err, &d); err != nil {
			return err
		}
	default:
		m, err := readSettings(ws[2:], quarantineSettings)
		if err != nil {
			return err
		}
		req := api.QuarantineRequest{Address: ws[1], Text: optional(m, "for")}
		if req.Minutes, err = number(m, "minutes"); err != nil {
			return err
		}
		if a := optional(m, "action"); a != nil {
			req.Action = (*api.QuarantineRequestAction)(a)
		}
		r, err := c.Client.AddToQuarantine(ctx, req)
		if err := read(r, err, &d); err != nil {
			return err
		}
	}
	fmt.Fprintf(c.Out, "%s is in quarantine until %s, action %s\n", d.Id, stamp(d.Until), d.Action)
	return nil
}

func quarantineArgs(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<address>", "IP address or hardware address of the device"}}
	}
	return settingOptions(quarantineSettings)(c, ws[1:])
}

func quarantineChanges(c *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return quarantined(c, ws)
	}
	return settingOptions(changeSettings)(c, ws[1:])
}

func blockArgs(_ *CLI, ws []string) []Option {
	if len(ws) == 0 {
		return []Option{{"<address>", "Address of the sender"}}
	}
	return settingOptions(blockSettings)(nil, ws[1:])
}

func quarantined(c *CLI, ws []string) []Option {
	return c.heldOptions(ws, func(s api.QuarantineStatus) []api.QuarantinedDevice { return s.Devices })
}

func waiting(c *CLI, ws []string) []Option {
	return c.heldOptions(ws, func(s api.QuarantineStatus) []api.QuarantinedDevice { return s.Waiting })
}

func (c *CLI) heldOptions(ws []string, of func(api.QuarantineStatus) []api.QuarantinedDevice) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	if s, err := c.isolated(context.Background()); err == nil {
		for _, d := range of(s) {
			out = append(out, Option{d.Id, or(d.Hostname, d.Text)})
		}
	}
	return out
}
