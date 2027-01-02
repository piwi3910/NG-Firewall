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

func (c *CLI) cluster(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"create", "invite", "join", "standby", "active", "remove", "leave"})
	if err != nil {
		return errors.New("use: cluster create|invite|join|standby|active|remove|leave")
	}
	a := arg(ws, 1)
	want, use := 2, map[string]string{
		"create": "<name> <port with the cable>", "invite": "<name>", "join": "<code>", "standby": "<name>", "active": "<name>", "remove": "<name>",
	}[op]
	switch op {
	case "create":
		want = 3
	case "leave":
		want = 1
	}
	if len(ws) != want {
		return fmt.Errorf("use: %s", strings.TrimSpace("cluster "+op+" "+use))
	}
	switch op {
	case "create":
		r, err := c.Client.CreateCluster(ctx, api.ClusterCreate{Name: a, Link: ws[2]})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "This firewall is the first member of a cluster. Add the second one with: cluster invite <name>")
	case "invite":
		var x api.ClusterCode
		r, err := c.Client.InviteMember(ctx, api.ClusterInvitation{Name: a})
		if err := read(r, err, &x); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Connect the cable, and type this on the second firewall before %s. It works once,\nand replaces the configuration of that firewall:\n\n  cluster join %s\n\n", stamp(x.Expires), x.Code)
	case "join":
		r, err := c.Client.JoinCluster(ctx, api.ClusterJoin{Code: a})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "This firewall joined the cluster")
	case "standby", "active":
		r, err := c.Client.SetStandby(ctx, a, api.ClusterStandby{Standby: op == "standby"})
		if err := read(r, err, nil); err != nil {
			return err
		}
		if op == "standby" {
			fmt.Fprintf(c.Out, "%s hands over its work. It gets work again with: cluster active %s\n", a, a)
		} else {
			fmt.Fprintf(c.Out, "%s can work again\n", a)
		}
	case "remove":
		r, err := c.Client.RemoveMember(ctx, a)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "%s is no longer in the cluster\n", a)
	case "leave":
		r, err := c.Client.LeaveCluster(ctx)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "This firewall works by itself now, with the addresses of the cluster")
	}
	return nil
}

func (c *CLI) showCluster(ctx context.Context) error {
	var s api.ClusterStatus
	r, err := c.Client.GetClusterStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s.Members) == 0 {
		fmt.Fprintln(c.Out, "This firewall is not in a cluster")
		return nil
	}
	if s.Removed != nil {
		fmt.Fprintln(c.Out, "This firewall was removed from the cluster and has no addresses. End it here with: cluster leave")
	}
	if s.Problem != nil {
		fmt.Fprintln(c.Out, *s.Problem)
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "MEMBER\tSTATE\tCONFIGURATION\tSOFTWARE\tSERVES")
		for _, m := range s.Members {
			state := "waiting"
			switch {
			case !m.Online:
				state = "OFFLINE"
			case m.Standby:
				state = "standby"
			case len(m.Active) > 0:
				state = "active"
			}
			cfg := "up to date"
			if m.Refused != nil {
				cfg = "REFUSED"
			} else if !m.InSync {
				cfg = "different"
			}
			mark := ""
			if s.Self != nil && *s.Self == m.Name {
				mark = " (this one)"
			}
			serves := "-"
			if len(m.Active) > 0 {
				serves = strings.Join(m.Active, ", ")
			}
			fmt.Fprintf(w, "%s%s\t%s\t%s\t%s\t%s\n", m.Name, mark, state, cfg, or(m.SoftwareVersion, "-"), serves)
		}
	})
	for _, m := range s.Members {
		if len(m.FailedPorts) > 0 {
			fmt.Fprintf(c.Out, "%s has no connection on %s\n", m.Name, strings.Join(m.FailedPorts, ", "))
		}
		for _, x := range []*string{m.Refused, m.Fault} {
			if x != nil {
				fmt.Fprintf(c.Out, "%s: %s\n", m.Name, *x)
			}
		}
	}
	return nil
}

func (c *CLI) memberNames([]string) []Option {
	var out []Option
	var s api.ClusterStatus
	if r, err := c.Client.GetClusterStatus(context.Background()); read(r, err, &s) == nil {
		for _, m := range s.Members {
			out = append(out, Option{m.Name, "Member"})
		}
	}
	return out
}
