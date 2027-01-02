package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) showRadius(ctx context.Context) error {
	var s api.RadiusStatus
	r, err := c.Client.GetRadiusStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if s.Remote != nil {
		fmt.Fprintf(c.Out, "Remote RADIUS servers in use: %s. Try one with: test radius <name>\n", strings.Join(*s.Remote, ", "))
		if !s.Enabled {
			return nil
		}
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

// testRadius asks a remote server about a user, or only whether it answers.
func (c *CLI) testRadius(ctx context.Context, ws []string) error {
	if len(ws) == 0 || len(ws) > 2 {
		return errors.New("use: test radius <server> [user name]")
	}
	var q api.RadiusTestRequest
	if len(ws) == 2 {
		p, err := c.ReadPassword("Password of " + ws[1] + ": ")
		if err != nil {
			return err
		}
		q.Username, q.Password = &ws[1], &p
	}
	var t api.RadiusTest
	r, err := c.Client.TestRadiusServer(ctx, ws[0], q)
	if err := read(r, err, &t); err != nil {
		return err
	}
	if !t.Answered {
		return errors.New(t.Message)
	}
	fmt.Fprintf(c.Out, "%s (%d ms)\n", t.Message, model.Int(t.Milliseconds))
	if t.Groups != nil {
		fmt.Fprintln(c.Out, "Groups:", strings.Join(*t.Groups, ", "))
	}
	return nil
}
