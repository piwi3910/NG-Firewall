package cli

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (c *CLI) certificates(ctx context.Context) error {
	var s []api.CertificateStatus
	r, err := c.Client.GetCertificates(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	var made []api.MadeCertificate
	// Older firewalls do not have this list.
	if r, err := c.Client.GetMadeCertificates(ctx); read(r, err, &made) != nil {
		made = nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CERTIFICATE\tSTATE\tEXPIRES\tISSUER\tNAMES\tUSED IN")
		for _, x := range s {
			expires, issuer := "-", "this firewall, for now"
			if x.SelfSigned == nil {
				issuer = or(x.Issuer, "-")
				if x.Expires != nil {
					expires = stamp(*x.Expires)
				}
			}
			used := "-"
			if x.UsedIn != nil && len(*x.UsedIn) > 0 {
				used = strings.Join(*x.UsedIn, ", ")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Name, x.State, expires, issuer, strings.Join(x.Domains, ", "), used)
			if x.Error != nil {
				fmt.Fprintf(w, "\t%s\n", strings.Join(strings.Fields(*x.Error), " "))
			}
			if x.Error != nil && x.Next != nil {
				fmt.Fprintf(w, "\tNext try at %s. To try now: renew certificate %s\n", stamp(*x.Next), x.Name)
			}
		}
	})
	if len(made) > 0 {
		fmt.Fprintln(c.Out, "\nMade by this firewall, because no certificate was chosen:")
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "FOR\tNAME\tEXPIRES")
			for _, x := range made {
				fmt.Fprintf(w, "%s\t%s\t%s\n", x.Use, x.Name, stamp(x.Expires))
			}
		})
	}
	return nil
}

func (c *CLI) authorities(ctx context.Context) error {
	var s []api.AuthorityStatus
	r, err := c.Client.GetAuthorities(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "AUTHORITY\tNAME ON DEVICES\tEXPIRES\tFINGERPRINT")
		for _, x := range s {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", x.Name, x.Subject, stamp(x.Expires), x.Fingerprint)
		}
	})
	return nil
}

func (c *CLI) revoke(ctx context.Context, name string) error {
	r, err := c.Client.RevokeCertificate(ctx, name)
	if err := read(r, err, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.Out, "Revoked. A new one is requested, see: show certificates")
	return nil
}

func (c *CLI) dnsProviders(ctx context.Context, code string) error {
	var all []api.DnsProvider
	r, err := c.Client.GetDnsProviders(ctx)
	if err := read(r, err, &all); err != nil {
		return err
	}
	if code == "" {
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "PROVIDER\tNAME")
			for _, p := range all {
				fmt.Fprintf(w, "%s\t%s\n", p.Code, p.Name)
			}
		})
		return nil
	}
	i := slices.IndexFunc(all, func(p api.DnsProvider) bool { return p.Code == code })
	if i < 0 {
		return fmt.Errorf("there is no provider %q. show dns-providers lists them", code)
	}
	p := all[i]
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SETTING\tNEEDED\tWHAT")
		row := func(word string, s api.DnsProviderSetting) {
			needed := "-"
			if s.Required != nil {
				needed = "yes"
			}
			what := s.Label
			if s.Help != nil {
				what += ". " + *s.Help
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", word, needed, what)
		}
		if p.Token != nil {
			row("token", *p.Token)
		}
		for _, s := range p.Settings {
			kind := "value"
			if s.Secret != nil {
				kind = "secret"
			}
			row("setting "+s.Name+" "+kind, s)
		}
		if p.Code == "rfc2136" {
			for _, s := range [][2]string{{"server", "Address of the DNS server"}, {"key-name", "Name of the TSIG key"}, {"key-algorithm", "Empty means hmac-sha256"}} {
				row(s[0], api.DnsProviderSetting{Label: s[1]})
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
