package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func (c *CLI) certificates(ctx context.Context) error {
	var s []api.CertificateStatus
	r, err := c.Client.GetCertificates(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CERTIFICATE\tSTATE\tEXPIRES\tISSUER\tNAMES")
		for _, x := range s {
			expires, issuer := "-", "this firewall, for now"
			if x.SelfSigned == nil {
				issuer = or(x.Issuer, "-")
				if x.Expires != nil {
					expires = stamp(*x.Expires)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", x.Name, x.State, expires, issuer, strings.Join(x.Domains, ", "))
			if x.Error != nil {
				fmt.Fprintf(w, "\t%s\n", strings.Join(strings.Fields(*x.Error), " "))
			}
			if x.Error != nil && x.Next != nil {
				fmt.Fprintf(w, "\tNext try at %s. To try now: renew certificate %s\n", stamp(*x.Next), x.Name)
			}
		}
	})
	return nil
}

func (c *CLI) renew(ctx context.Context, name string) error {
	r, err := c.Client.RenewCertificate(ctx, name)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Requested. See how it goes with: show certificates")
	return nil
}

func (c *CLI) published(ctx context.Context) error {
	var s []api.PublishedStatus
	r, err := c.Client.GetPublishedStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SERVICE\tSERVER\tSTATE\tNOW\tTOTAL\tRECEIVED\tSENT")
		for _, x := range s {
			state := "down"
			if x.Up {
				state = "up"
			}
			fmt.Fprintf(w, "%s\t\t%s\t%d\t%d\t%s\t%s\n", x.Name, state, x.Connections, x.TotalConnections, size(x.BytesIn), size(x.BytesOut))
			for _, v := range x.Servers {
				fmt.Fprintf(w, "\t%s %s\t%s\t%d\t%d\t\t%s\n", v.Name, v.Address, v.State, v.Connections, v.TotalConnections, or(v.Check, ""))
			}
		}
	})
	return nil
}
