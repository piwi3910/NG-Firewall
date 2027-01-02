package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) blocked(ctx context.Context) (api.BlockedStatus, error) {
	var s api.BlockedStatus
	r, err := c.Client.GetBlocked(ctx)
	return s, read(r, err, &s)
}

func (c *CLI) showBlocked(ctx context.Context) error {
	s, err := c.blocked(ctx)
	if err != nil {
		return err
	}
	if !s.Enabled && len(s.Senders) == 0 {
		fmt.Fprintln(c.Out, "No policy blocks a sender, and automatic blocks are off. Turn them on with: set block-attackers enabled zone <zone>")
		return nil
	}
	if len(s.Senders) == 0 {
		fmt.Fprintln(c.Out, "No sender is blocked")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SENDER\tSINCE\tUNTIL\tWHY")
		for _, x := range s.Senders {
			why := x.Text
			if x.By != nil {
				why = *x.By + ": " + why
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", x.Address, stamp(x.Since), stamp(x.Until), why)
		}
	})
	return nil
}

func (c *CLI) block(ctx context.Context, ws []string) error {
	if len(ws) == 0 {
		return errors.New(`use: block <address> [minutes 60] [for "Reason"]`)
	}
	m, err := readSettings(ws[1:], quarantineSettings)
	if err != nil {
		return err
	}
	req := api.QuarantineRequest{Address: ws[0], Text: optional(m, "for")}
	if req.Minutes, err = number(m, "minutes"); err != nil {
		return err
	}
	var x api.BlockedSender
	r, err := c.Client.BlockSender(ctx, req)
	if err := read(r, err, &x); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s is blocked until %s\n", x.Address, stamp(x.Until))
	return nil
}

func (c *CLI) unblock(ctx context.Context, ws []string) error {
	if len(ws) != 1 {
		return errors.New("use: unblock <address>")
	}
	r, err := c.Client.UnblockSender(ctx, &api.UnblockSenderParams{Address: ws[0]})
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "The sender is no longer blocked")
	return nil
}

func blockedSenders(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var out []Option
	if s, err := c.blocked(context.Background()); err == nil {
		for _, x := range s.Senders {
			out = append(out, Option{x.Address, x.Text})
		}
	}
	return out
}
