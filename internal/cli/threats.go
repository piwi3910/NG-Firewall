package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c *CLI) showThreatFeeds(ctx context.Context) error {
	var s []api.ThreatFeed
	r, err := c.Client.GetThreatFeeds(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	for i, f := range s {
		if i > 0 {
			fmt.Fprintln(c.Out)
		}
		use := "address object"
		if f.Kind == api.ThreatFeedKindSignatures {
			use = "source of intrusion prevention"
		}
		fmt.Fprintf(c.Out, "%s: %s (%s)\n  %s\n  Updated every %s at most\n  %s\n  Terms: %s\n", f.Name, f.Title, use, f.Description,
			time.Duration(f.UpdateMinutes)*time.Minute, f.Credit, f.Terms)
		if f.KeyPage != nil {
			fmt.Fprintf(c.Out, "  Needs your key (%s): %s\n", map[api.ThreatFeedPrice]string{api.ThreatFeedPriceAccount: "free account", api.ThreatFeedPricePaid: "subscription"}[f.Price], *f.KeyPage)
		}
	}
	return nil
}

func (c *CLI) showThreats(ctx context.Context) error {
	var s api.ThreatStatus
	r, err := c.Client.GetThreatStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if !s.Active {
		fmt.Fprintln(c.Out, "Off. The running configuration does not block lists")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "LIST\tENTRIES\tPACKETS FROM IT\tPACKETS TO IT\tUPDATED")
		for _, l := range s.Lists {
			at := "-"
			if l.Updated != nil {
				at = stamp(*l.Updated)
			}
			if l.Error != nil {
				at += ", last download failed: " + *l.Error
			}
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%s\n", l.Name, l.Entries, l.PacketsIn, l.PacketsOut, at)
		}
	})
	fmt.Fprintln(c.Out, "\nPackets were stopped in the last seven days.")
	if len(s.Devices) > 0 {
		fmt.Fprintln(c.Out, "\nDevices inside that tried to reach a listed address. Check them:")
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "DEVICE\tATTEMPTS\tLAST\tDESTINATION\tLIST")
			for _, d := range s.Devices {
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n", d.Address, d.Attempts, stamp(d.Last), d.Destination, d.List)
			}
		})
	}
	for _, p := range s.Ports {
		if p.Early {
			fmt.Fprintf(c.Out, "\nPort %s: the network card drops listed senders\n", p.Name)
		} else {
			fmt.Fprintf(c.Out, "\nPort %s: the firewall rules drop listed senders. %s\n", p.Name, or(p.Reason, ""))
		}
	}
	return nil
}

// threatLine is one threat in the live feed.
func threatLine(t api.ThreatEvent) string {
	state := "detected"
	if t.Blocked {
		state = "blocked"
	}
	out := []string{t.Time.Local().Format(time.DateTime), state, string(t.Source), t.Title}
	add := func(name string, v *string) {
		if v != nil && *v != "" {
			out = append(out, name+" "+*v)
		}
	}
	add("device", t.Device)
	if t.DeviceName != nil {
		out = append(out, "("+*t.DeviceName+")")
	}
	add("remote", t.Remote)
	add("country", t.Country)
	add("signature", t.Signature)
	add("category", t.Category)
	add("list", t.List)
	add("policy", t.Policy)
	return strings.Join(out, " ")
}

func (c *CLI) showThreatCenter(ctx context.Context, ws []string) error {
	follow := arg(ws, 0) == "follow"
	if follow {
		ws = ws[1:]
	}
	limit, text := 20, strings.Join(ws, " ")
	q := api.GetThreatEventsParams{Limit: &limit, Search: &text}
	show := func(seen map[string]bool) (map[string]bool, error) {
		var l []api.ThreatEvent
		r, err := c.Client.GetThreatEvents(ctx, &q)
		if err := read(r, err, &l); err != nil {
			return seen, err
		}
		now := map[string]bool{}
		for _, t := range slices.Backward(l) {
			if now[t.Id] = true; !seen[t.Id] {
				fmt.Fprintln(c.Out, threatLine(t))
			}
		}
		if seen == nil && len(l) == 0 {
			fmt.Fprintln(c.Out, "No threats were found")
		}
		return now, nil
	}
	if !follow {
		var s api.ThreatSummary
		r, err := c.Client.GetThreatSummary(ctx, &api.GetThreatSummaryParams{})
		if err := read(r, err, &s); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "%d threats since %s, %d blocked\n\n", s.Total, stamp(s.Since), s.Blocked)
		if s.Total > 0 {
			c.table(func(w io.Writer) {
				fmt.Fprintln(w, "\tTOTAL\tBLOCKED")
				for _, l := range [][]api.ThreatCount{s.Sources, s.Devices, s.Countries} {
					for _, x := range l[:min(len(l), 5)] {
						name := x.Value
						if x.Label != nil {
							name += " (" + *x.Label + ")"
						}
						fmt.Fprintf(w, "%s\t%d\t%d\n", name, x.Total, x.Blocked)
					}
				}
			})
			fmt.Fprintln(c.Out)
		}
		_, err = show(nil)
		return err
	}
	var stop <-chan struct{}
	if c.typed != nil {
		fmt.Fprintln(c.Out, "Press Enter to stop")
		stop = c.typed()
	}
	var seen map[string]bool
	for {
		next, err := show(seen)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			fmt.Fprintln(c.Out, err) // such as while the service restarts
			if stop == nil {
				return err
			}
		}
		seen, limit = next, 1000
		// Some threats take a moment to arrive in the log, but not a minute.
		since := time.Now().Add(-time.Minute)
		q.Since = &since
		select {
		case <-ctx.Done():
			return nil
		case <-stop:
			return nil
		case <-time.After(followEvery):
		}
	}
}

func (c *CLI) showThreatSources(ctx context.Context) error {
	var s []api.ThreatSource
	r, err := c.Client.GetThreatSources(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SOURCE\tKIND\tENTRIES\tIN USE\tHITS\tONLY HERE\tUPDATED\tNEXT\tLAST CHANGE")
		for _, x := range s {
			used, at, change, hits, unique, next := "no", "never", "-", "-", "-", "-"
			if x.Hits != nil {
				hits = fmt.Sprint(*x.Hits)
			}
			if x.Unique != nil {
				unique = fmt.Sprint(*x.Unique)
			}
			if x.Next != nil {
				next = stamp(*x.Next)
			}
			if x.Used {
				used = "yes"
			}
			if x.Updated != nil {
				at = stamp(*x.Updated)
			}
			if x.Error != nil {
				at += ", last download failed: " + *x.Error
			}
			if x.Changed != nil {
				if change = stamp(*x.Changed); x.Added != nil {
					change += fmt.Sprintf(", %d new", *x.Added)
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", x.Name, x.Kind, x.Entries, used, hits, unique, at, next, change)
		}
	})
	for _, x := range s {
		for _, h := range model.List(x.Hints) {
			fmt.Fprintf(c.Out, "\n%s: %s\n", x.Name, h)
		}
		for _, o := range model.List(x.Overlap) {
			if x.Entries > 0 && o.Entries*10 >= x.Entries*9 {
				fmt.Fprintf(c.Out, "\n%s: %d of its %d entries are also in %s\n", x.Name, o.Entries, x.Entries, o.List)
			}
		}
	}
	return nil
}

var threatSubjects = []string{"signature", "category", "address", "domain"}

func (c *CLI) threat(ctx context.Context, ws []string) error {
	use := errors.New("use: threat allow|block signature|category|address|domain <value> [days <number>] [list <name>] [reason <text>], or: threat refresh <feed>")
	if len(ws) == 2 && ws[0] == "refresh" {
		r, err := c.Client.RefreshThreatSource(ctx, ws[1])
		if err := read(r, err, nil); err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "%s is downloaded now. See: show threat-sources\n", ws[1])
		return nil
	}
	if len(ws) < 3 {
		return use
	}
	action, err := conf.Pick(ws[0], []string{"allow", "block"})
	if err != nil {
		return use
	}
	about, err := conf.Pick(ws[1], threatSubjects)
	if err != nil {
		return use
	}
	d := api.ThreatDecision{Action: api.ThreatDecisionAction(action), About: api.ThreatDecisionAbout(about), Value: ws[2]}
	var lists []string
	for rest := ws[3:]; len(rest) > 0; rest = rest[2:] {
		if len(rest) < 2 || about == "signature" || about == "category" {
			return use
		}
		switch rest[0] {
		case "days":
			n, err := strconv.Atoi(rest[1])
			if err != nil {
				return use
			}
			d.Days = &n
		case "list":
			lists = append(lists, rest[1])
			d.Lists = &lists
		case "reason":
			text := strings.Join(rest[1:], " ")
			d.Reason, rest = &text, rest[:2]
		default:
			return use
		}
	}
	var out api.ThreatDecisionResult
	r, err := c.Client.DecideThreat(ctx, d)
	if err := read(r, err, &out); err != nil {
		return err
	}
	if out.Version == nil {
		fmt.Fprintf(c.Out, "%s. It was so already\n", out.Text)
		return nil
	}
	fmt.Fprintf(c.Out, "%s (version %d)\n", out.Text, *out.Version)
	return nil
}

func (c *CLI) showThreatLookup(ctx context.Context, ws []string) error {
	if len(ws) != 1 {
		return errors.New("use: show threat-lookup <address, network, domain, URL or fingerprint>")
	}
	var l api.ThreatLookup
	r, err := c.Client.LookupThreat(ctx, &api.LookupThreatParams{Value: ws[0]})
	if err := read(r, err, &l); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "%s %s", l.Value, map[api.ThreatLookupVerdict]string{
		api.ThreatLookupVerdictAllowed: "is allowed", api.ThreatLookupVerdictBlocked: "is blocked",
		api.ThreatLookupVerdictLogged: "goes to the log and is let through", api.ThreatLookupVerdictClear: "is not stopped by any list"}[l.Verdict])
	if l.By != nil {
		fmt.Fprintf(c.Out, " by %s", *l.By)
	}
	if l.Country != nil {
		fmt.Fprintf(c.Out, " (%s)", *l.Country)
	}
	fmt.Fprintf(c.Out, ". %d lists were searched\n", l.Searched)
	if o := l.Override; o != nil {
		fmt.Fprintf(c.Out, "Override: %s %s", o.Action, o.Value)
		if o.Reason != nil {
			fmt.Fprintf(c.Out, ", %s", *o.Reason)
		}
		if o.Until != nil {
			fmt.Fprintf(c.Out, ", until %s", stamp(*o.Until))
		}
		if o.By != nil {
			fmt.Fprintf(c.Out, ", added by %s", *o.By)
		}
		fmt.Fprintln(c.Out)
	}
	if len(l.Matches) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "LIST\tKIND\tENTRY\tSINCE\tACTION")
			for _, m := range l.Matches {
				since, action := "-", "not in use"
				if m.Since != nil {
					since = stamp(*m.Since)
				}
				if m.Used && m.Action != nil {
					action = string(*m.Action)
				}
				entry := m.Entry
				if m.Signature != nil {
					entry = *m.Signature + " " + entry
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.List, m.Kind, entry, since, action)
			}
		})
	}
	if len(l.Hits) > 0 {
		fmt.Fprintln(c.Out, "\nThreats of the last seven days:")
		for _, t := range l.Hits {
			fmt.Fprintln(c.Out, threatLine(t))
		}
	}
	for _, n := range model.List(l.Notes) {
		fmt.Fprintf(c.Out, "\n%s\n", n)
	}
	return nil
}

func threatFeedArgs(c *CLI, ws []string) []Option {
	if len(ws) > 0 {
		return nil
	}
	var s []api.ThreatSource
	r, err := c.Client.GetThreatSources(context.Background())
	if read(r, err, &s) != nil {
		return nil
	}
	var out []Option
	for _, x := range s {
		if x.Kind == api.ThreatSourceKindAddresses {
			out = append(out, Option{x.Name, fmt.Sprintf("%d entries", x.Entries)})
		}
	}
	return out
}

func threatArgs(c *CLI, ws []string) []Option {
	switch {
	case len(ws) == 0:
		return []Option{{"signature", "A signature of intrusion prevention, by its number"}, {"category", "A category of signatures"}, {"address", "An address or network on the internet, for threat blocking"}, {"domain", "A domain and what is below it, through the DNS filter"}}
	case len(ws) == 1 && ws[0] == "category":
		var s api.IpsStatus
		r, err := c.Client.GetIpsStatus(context.Background())
		if read(r, err, &s) != nil || s.Categories == nil {
			return nil
		}
		var out []Option
		for _, x := range *s.Categories {
			out = append(out, Option{x.Name, fmt.Sprintf("%d signatures", x.Signatures)})
		}
		return out
	case len(ws) >= 3 && ws[len(ws)-1] == "list":
		return threatFeedArgs(c, nil)
	case len(ws) >= 2 && len(ws)%2 == 0 && (ws[0] == "address" || ws[0] == "domain") && !slices.Contains(ws, "reason"):
		out := []Option{{"days", "End it after so many days"}, {"reason", "Why. This goes last"}}
		if ws[0] == "address" {
			out = append(out, Option{"list", "Only allow it although this list has it"})
		}
		return out
	}
	return nil
}
