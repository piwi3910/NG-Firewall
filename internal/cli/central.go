package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/conf"
)

func (c *CLI) central(ctx context.Context, ws []string) error {
	op, err := conf.Pick(arg(ws, 0), []string{"invite", "join", "leave", "preview"})
	if err != nil {
		return errors.New("use: central invite <name>, central join <code>, central leave or central preview")
	}
	switch op {
	case "invite":
		if len(ws) != 2 {
			return errors.New("use: central invite <name>")
		}
		var a api.CentralCode
		r, err := c.Client.InviteFirewall(ctx, api.CentralInvitation{Name: ws[1]})
		if err := read(r, err, &a); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "Type this on the other firewall before %s. It works once:\n\n  central join %s\n\n", stamp(a.Expires), a.Code)
	case "join":
		if len(ws) != 2 {
			return errors.New("use: central join <code>")
		}
		r, err := c.Client.JoinCentral(ctx, api.CentralJoin{Code: ws[1]})
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "This firewall joined the server")
	case "leave":
		r, err := c.Client.LeaveCentral(ctx)
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintln(c.Out, "This firewall left the server. What the server shared can now be changed here")
	case "preview":
		var ps []api.CentralPreview
		r, err := c.Client.PreviewCentral(ctx)
		if err := read(r, err, &ps); err != nil {
			return err
		}
		if len(ps) == 0 {
			fmt.Fprintln(c.Out, "The draft changes nothing on the firewalls")
		}
		for _, p := range ps {
			fmt.Fprintf(c.Out, "%s:\n", p.Firewall)
			if p.Error != nil {
				fmt.Fprintf(c.Out, "cannot be asked: %s\n", *p.Error)
				continue
			}
			c.compare(p.Changes)
			for _, x := range p.Problems {
				fmt.Fprintf(c.Out, "REFUSED: %s: %s\n", conf.PathWords(x.Path), x.Message)
			}
		}
	}
	return nil
}

func (c *CLI) showCentral(ctx context.Context) error {
	var s api.CentralStatus
	r, err := c.Client.GetCentralStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case s.Role == nil:
		fmt.Fprintln(c.Out, "Central management is off")
	case s.Server != nil:
		l := s.Server
		link := "not connected"
		if l.Connected {
			link = "connected to " + or(l.Address, "")
		}
		c.table(func(w io.Writer) {
			fmt.Fprintf(w, "Server\t%s\n", link)
			fmt.Fprintf(w, "Last contact\t%s\n", when(l.LastContact))
			fmt.Fprintf(w, "Shared configurations\t%s\n", or(ptr(strings.Join(l.Shared, ", ")), "none"))
			if l.Version != nil {
				fmt.Fprintf(w, "From\tversion %d of the server, %s\n", *l.Version, when(l.Issued))
			}
			for name, v := range map[string]*string{"Connection problem": l.Error, "Refused": l.Refused} {
				if v != nil {
					fmt.Fprintf(w, "%s\t%s\n", name, *v)
				}
			}
		})
		for _, p := range s.Managed {
			fmt.Fprintf(c.Out, "  managed by the server: %s\n", conf.PathWords(p))
		}
	default:
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "FIREWALL\tSTATE\tLAST CONTACT\tADDRESS\tSOFTWARE\tVERSION")
			for _, f := range s.Firewalls {
				state := "offline"
				switch {
				case f.Connected && f.Refused != nil:
					state = "REFUSED"
				case f.Connected && f.InSync:
					state = "up to date"
				case f.Connected:
					state = "updating"
				}
				v := "-"
				if f.Version != nil {
					v = fmt.Sprint(*f.Version)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", f.Name, state, when(f.LastContact), or(f.Address, "-"), or(f.SoftwareVersion, "-"), v)
				for _, x := range []*string{f.Refused, f.Fault} {
					if x != nil {
						fmt.Fprintf(w, "\t%s\n", *x)
					}
				}
			}
		})
	}
	return nil
}
