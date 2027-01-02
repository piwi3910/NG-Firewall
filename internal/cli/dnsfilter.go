package cli

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// listed is how many entries of a list a command prints.
const listed = 10

func (c *CLI) counted(title string, l []api.Counted) {
	if len(l) == 0 {
		return
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, title+"\tQUESTIONS")
		for _, x := range l[:min(listed, len(l))] {
			fmt.Fprintf(w, "%s\t%d\n", or(x.Name, x.Key), x.Count)
		}
	})
}

func (c *CLI) showDnsActivity(ctx context.Context, back string) error {
	p := &api.GetDnsActivityParams{}
	if back != "" {
		p.Range = model.Ptr(api.DnsRange(back))
	}
	var a api.DnsActivity
	r, err := c.Client.GetDnsActivity(ctx, p)
	if err := read(r, err, &a); err != nil {
		return err
	}
	blocked := ""
	if a.TotalQuestions > 0 {
		blocked = fmt.Sprintf(" (%.1f%%)", 100*float64(a.TotalBlocked)/float64(a.TotalQuestions))
	}
	fmt.Fprintf(c.Out, "%d questions since %s, %d blocked%s\n", a.TotalQuestions, stamp(a.From), a.TotalBlocked, blocked)
	c.counted("BLOCKED MOST", a.BlockedNames)
	c.counted("CATEGORY", a.Categories)
	c.counted("DEVICE", a.Devices)
	c.counted("ASKED FOR MOST", a.Names)
	return nil
}

func (c *CLI) showDnsQuestions(ctx context.Context, what string) error {
	p := &api.GetDnsQuestionsParams{Limit: model.Ptr(50)}
	if _, err := netip.ParseAddr(what); err == nil {
		p.Device = &what
	} else if result := api.DnsResult(what); result.Valid() {
		p.Result = &result
	} else if what != "" {
		p.Name = &what
	}
	var q api.DnsQuestions
	r, err := c.Client.GetDnsQuestions(ctx, p)
	if err := read(r, err, &q); err != nil {
		return err
	}
	if len(q.Questions) == 0 {
		fmt.Fprintln(c.Out, "No such questions in the last day")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "TIME\tDEVICE\tNAME\tTYPE\tRESULT\tWHY")
		for _, x := range q.Questions {
			why := []string{}
			for _, s := range []*string{x.Category, x.By, x.Group} {
				if s != nil {
					why = append(why, *s)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", stamp(x.Time), or(x.DeviceName, x.Device), x.Name, x.Type, x.Result, strings.Join(why, ", "))
		}
	})
	return nil
}

func (c *CLI) showDnsLists(ctx context.Context) error {
	var s api.DnsListsStatus
	r, err := c.Client.GetDnsLists(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CATEGORY\tLIST\tUSED\tNAMES\tDOWNLOADED\tPROBLEM")
		line := func(category string, l api.DnsListStatus) {
			used, updated := "no", "-"
			if l.Used {
				used = "yes"
			}
			if l.Updated != nil {
				updated = stamp(*l.Updated)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", category, l.Name, used, l.Entries, updated, or(l.Error, ""))
		}
		for _, l := range s.Lists {
			line("-", l)
		}
		for _, x := range s.Categories {
			for _, l := range x.Lists {
				line(x.Name, l)
			}
		}
	})
	return nil
}

func (c *CLI) showDnsZones(ctx context.Context) error {
	var s api.DnsZonesStatus
	r, err := c.Client.GetDnsZones(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s.Zones) == 0 {
		fmt.Fprintln(c.Out, "No zones")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "ZONE\tVIEW\tKIND\tSERIAL\tSTATE")
		for _, z := range s.Zones {
			state, serial := "answers", "-"
			switch {
			case z.Error != nil:
				state = *z.Error
			case model.Bool(z.Expired):
				state = "too old, gives no answers"
			case model.Bool(z.Waiting):
				state = "starting"
			}
			if z.Serial != nil {
				serial = fmt.Sprint(*z.Serial)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", z.Name, or(z.View, "-"), z.Kind, serial, state)
		}
	})
	for _, z := range s.Zones {
		if z.View == nil && z.Ds != nil && len(*z.Ds) > 0 {
			fmt.Fprintf(c.Out, "\nFor the registrar of %s\n", z.Name)
			for _, d := range *z.Ds {
				fmt.Fprintln(c.Out, "  "+d)
			}
		}
	}
	return nil
}

func (c *CLI) showAiUsage(ctx context.Context, back string) error {
	p := &api.GetAiUsageParams{}
	if back != "" {
		p.Range = model.Ptr(api.HistoryRange(back))
	}
	var u api.AiUsage
	r, err := c.Client.GetAiUsage(ctx, p)
	if err := read(r, err, &u); err != nil {
		return err
	}
	t := u.Total
	fmt.Fprintf(c.Out, "$%.2f for %d requests since %s, with %d tokens in and %d out\n", t.Dollars, t.Requests, stamp(u.From), t.InputTokens, t.OutputTokens)
	if u.Unpriced > 0 {
		fmt.Fprintf(c.Out, "The price of %d of them is not known\n", u.Unpriced)
	}
	if u.TotalRefused+u.TotalFailed > 0 {
		fmt.Fprintf(c.Out, "%d more were refused, and %d failed\n", u.TotalRefused, u.TotalFailed)
	}
	for _, x := range []struct {
		title string
		of    []api.AiUsed
	}{{"PERSON OR DEVICE", u.People}, {"MODEL", u.Models}, {"PROFILE", u.Profiles}} {
		if len(x.of) == 0 {
			continue
		}
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, x.title+"\tREQUESTS\tTOKENS IN\tTOKENS OUT\tCOST")
			for _, l := range x.of[:min(listed, len(x.of))] {
				name := l.Key
				if name == "" {
					name = "-"
				}
				fmt.Fprintf(w, "%s\t%d\t%d\t%d\t$%.2f\n", name, l.Requests, l.InputTokens, l.OutputTokens, l.Dollars)
			}
		})
	}
	if len(u.Budgets) == 0 {
		return nil
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "BUDGET\tSINCE\tCOST\tTOKENS")
		for _, b := range u.Budgets {
			cost, tokens := "-", "-"
			if b.Dollars != nil {
				cost = fmt.Sprintf("$%.2f of $%.2f", b.DollarsUsed, *b.Dollars)
			}
			if b.Tokens != nil {
				tokens = fmt.Sprintf("%d of %d", b.TokensUsed, *b.Tokens)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", b.Profile, stamp(b.Since), cost, tokens)
		}
	})
	return nil
}
