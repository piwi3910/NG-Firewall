package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// followEvery is how often to ask for new log entries.
const followEvery = time.Second

func state(s api.ModuleState, message *string) string {
	if message == nil {
		return string(s)
	}
	return string(s) + ": " + *message
}

func used(memory *int64, cpu *float64) string {
	if memory == nil || cpu == nil {
		return "-\t-"
	}
	return fmt.Sprintf("%s\t%.1f%%", size(*memory), *cpu)
}

// pause is how long measured waits before it asks again.
var pause = 700 * time.Millisecond

// measured asks with get until everything that runs has its memory. The firewall
// measures only while somebody looks, so the first answer can lack it.
func measured[T any](ctx context.Context, get func() ([]T, error), lacks func(T) bool) ([]T, error) {
	for n := 0; ; n++ {
		s, err := get()
		if err != nil || n == 5 || !slices.ContainsFunc(s, lacks) {
			return s, err
		}
		select {
		case <-ctx.Done():
			return s, nil
		case <-time.After(pause):
		}
	}
}

func (c *CLI) showModules(ctx context.Context) error {
	s, err := measured(ctx, func() (s []api.ModuleStatus, err error) {
		r, err := c.Client.GetModules(ctx)
		err = read(r, err, &s)
		return s, err
	}, func(m api.ModuleStatus) bool { return m.State == api.ModuleStateRunning && m.MemoryBytes == nil })
	if err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "MODULE\tVERSION\tMEMORY\tPROCESSOR\tSTATE")
		for _, m := range s {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", m.Name, or(m.Version, "-"), used(m.MemoryBytes, m.CpuPercent), state(m.State, m.Message))
		}
	})
	return nil
}

func (c *CLI) showApps(ctx context.Context, search string) error {
	var s api.AppCatalog
	r, err := c.Client.GetApps(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	search = strings.ToLower(search)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CATEGORY\tAPP\tDESCRIPTION")
		for _, a := range s.Apps {
			if strings.Contains(strings.ToLower(a.Category+" "+a.Name+" "+a.Title+" "+strings.Join(model.List(a.PartOf), " ")), search) {
				fmt.Fprintf(w, "%s\t%s\t%s\n", or(&a.Category, "your own"), a.Name, a.Title)
			}
		}
	})
	return nil
}

func (c *CLI) showServices(ctx context.Context, search string) error {
	var s api.ServiceCatalog
	r, err := c.Client.GetServices(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	titles := map[string]string{}
	for _, x := range s.Categories {
		titles[x.Name] = x.Title
	}
	parts := map[string][]string{} // of services with several protocols
	for _, x := range s.Services {
		if x.PartOf != nil {
			parts[*x.PartOf] = append(parts[*x.PartOf], strings.TrimSpace(x.Protocol+" "+strings.Join(model.List(x.Ports), ", ")))
		}
	}
	search = strings.ToLower(search)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SERVICE\tPROTOCOLS AND PORTS\tDESCRIPTION")
		for _, x := range s.Services {
			if x.PartOf != nil {
				continue
			}
			what := strings.TrimSpace(x.Protocol + " " + strings.Join(append(model.List(x.Ports), model.List(x.Members)...), ", "))
			if l := parts[x.Name]; l != nil {
				what = strings.Join(l, "; ")
			}
			if strings.Contains(strings.ToLower(strings.Join([]string{x.Name, x.Title, titles[x.Category], what}, " ")), search) {
				fmt.Fprintf(w, "%s\t%s\t%s\n", x.Name, what, x.Title)
			}
		}
	})
	return nil
}

// showFileTypes lists the file types that every firewall has.
func (c *CLI) showFileTypes(ctx context.Context, search string) error {
	var s []api.FileType
	r, err := c.Client.GetKnownFileTypes(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	search = strings.ToLower(search)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "FILE TYPE\tDESCRIPTION\tEXTENSIONS AND MEMBERS")
		for _, t := range s {
			what := strings.Join(append(model.List(t.Extensions), model.List(t.Members)...), ", ")
			if strings.Contains(strings.ToLower(t.Name+" "+*t.Description+" "+what), search) {
				fmt.Fprintf(w, "%s\t%s\t%s\n", t.Name, *t.Description, what)
			}
		}
	})
	return nil
}

func (c *CLI) showContainers(ctx context.Context) error {
	s, err := measured(ctx, func() (s []api.ContainerStatus, err error) {
		r, err := c.Client.GetContainers(ctx)
		err = read(r, err, &s)
		return s, err
	}, func(m api.ContainerStatus) bool { return m.State == api.ModuleStateRunning && m.MemoryBytes == nil })
	if err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "CONTAINER\tADDRESS\tIMAGE\tMEMORY\tPROCESSOR\tSTATE")
		for _, m := range s {
			image, _, _ := strings.Cut(m.Image, "@")
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", m.Name, or(m.Address, "-"), image, used(m.MemoryBytes, m.CpuPercent), state(m.State, m.Message))
			if m.Companions != nil {
				for _, x := range *m.Companions {
					image, _, _ := strings.Cut(x.Image, "@")
					fmt.Fprintf(w, "  with %s\tsame\t%s\t\t\t%s\n", x.Name, image, state(x.State, x.Message))
				}
			}
		}
	})
	for _, m := range s {
		if l := model.List(m.VirtualFunctions); len(l) > 0 {
			fmt.Fprintf(c.Out, "%s also has %s (SR-IOV), which bypasses the firewall\n", m.Name, strings.Join(l, " and "))
		}
		if m.Web != nil {
			fmt.Fprintf(c.Out, "Open %s at %s\n", m.Name, *m.Web)
		}
		if m.Newer != nil {
			fmt.Fprintf(c.Out, "The catalogue has %s %s. In configuration mode: app update %s\n", m.Name, *m.Newer, m.Name)
		}
	}
	return nil
}

func (c *CLI) showIps(ctx context.Context) error {
	var s api.IpsStatus
	r, err := c.Client.GetIpsStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if len(s.Engines) == 0 {
		fmt.Fprintln(c.Out, "Off. No policy in the running configuration uses inspection")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "ENGINE\tSTATE\tSIGNATURES\tOF THESE BLOCK")
		for _, e := range s.Engines {
			if e.Running {
				fmt.Fprintf(w, "%s\trunning\t%d\t%d\n", e.Mode, e.Signatures, e.Blocking)
			} else {
				fmt.Fprintf(w, "%s\tnot running\t-\t-\n", e.Mode)
			}
		}
	})
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SOURCE\tSIGNATURES\tUPDATED")
		for _, x := range s.Sources {
			at := "never"
			if x.Updated != nil {
				at = stamp(*x.Updated)
			}
			if x.Error != nil {
				at += ", last download failed: " + *x.Error
			}
			fmt.Fprintf(w, "%s\t%d\t%s\n", x.Name, x.Signatures, at)
		}
	})
	if s.Categories != nil && len(*s.Categories) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "CATEGORY\tSIGNATURES\tOF THESE BLOCK\tSOURCES")
			for _, x := range *s.Categories {
				fmt.Fprintf(w, "%s\t%d\t%d\t%s\n", x.Name, x.Signatures, x.Blocking, strings.Join(x.Sources, ", "))
			}
		})
	}
	return nil
}

func (c *CLI) showDnsFilter(ctx context.Context) error {
	var s api.DnsFilterStatus
	r, err := c.Client.GetDnsFilterStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case !s.Enabled:
		fmt.Fprintln(c.Out, "Off. Turn it on with: set dns-filter enabled")
		return nil
	case s.Filtering:
		fmt.Fprintln(c.Out, "Names are filtered")
	default:
		fmt.Fprintln(c.Out, "The filter does not answer yet. Devices get answers without it")
	}
	if s.Settled != nil && !*s.Settled {
		fmt.Fprintln(c.Out, "The latest settings are still on their way to it")
	}
	if s.Error != nil {
		fmt.Fprintln(c.Out, "Problem: "+*s.Error)
	}
	return nil
}

func (c *CLI) showAiGateway(ctx context.Context) error {
	var s api.AiGatewayStatus
	r, err := c.Client.GetAiGatewayStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case !s.Enabled:
		fmt.Fprintln(c.Out, "Off. Turn it on with: set ai-gateway enabled")
		return nil
	case s.Working:
		fmt.Fprintln(c.Out, "Programs can use the gateway")
	default:
		fmt.Fprintln(c.Out, "The gateway does not answer yet")
	}
	if s.Settled != nil && !*s.Settled {
		fmt.Fprintln(c.Out, "The latest settings are still on their way to it")
	}
	if s.Error != nil {
		fmt.Fprintln(c.Out, "Problem: "+*s.Error)
	}
	return nil
}

func (c *CLI) showAiPromptClasses(ctx context.Context) error {
	var l []api.AiClassReport
	r, err := c.Client.GetAiPromptClasses(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "There are no kinds of questions. Add one with: set ai-gateway prompt-class")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "KIND\tEXAMPLES\tRECOGNIZED\tRIGHT WHEN CHOSEN\tALMOST THE SAME AS")
		for _, x := range l {
			like := "-"
			if x.Like != nil {
				like = *x.Like
			}
			fmt.Fprintf(w, "%s\t%d\t%.0f%%\t%.0f%%\t%s\n", x.Name, x.Examples, 100*x.Recognized, 100*x.Trust, like)
		}
	})
	return nil
}

func (c *CLI) dnsFinds(ctx context.Context) ([]api.DnsFind, error) {
	var l []api.DnsFind
	r, err := c.Client.GetDnsFinds(ctx)
	return l, read(r, err, &l)
}

func (c *CLI) showDnsFinds(ctx context.Context) error {
	l, err := c.dnsFinds(ctx)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "No device asked for names in a suspicious way in the last month")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DEVICE\tKIND\tDOMAIN\tNAMES\tLAST\tSTOPPED UNTIL\tSUCH AS")
		for _, x := range l {
			domain, until := "-", "-"
			if x.Domain != nil {
				domain = *x.Domain
			}
			if x.StoppedUntil != nil {
				until = stamp(*x.StoppedUntil)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", x.Device, x.Kind, domain, x.Names, stamp(x.Last), until, x.Samples[0])
		}
	})
	return nil
}

// dnsFinds completes a device, and then a domain it used.
func dnsFinds(c *CLI, ws []string) []Option {
	l, err := c.dnsFinds(context.Background())
	if err != nil {
		return nil
	}
	var out []Option
	for _, x := range l {
		switch {
		case len(ws) == 0:
			out = append(out, Option{x.Device, string(x.Kind)})
		case len(ws) == 1 && ws[0] == x.Device && x.Domain != nil:
			out = append(out, Option{*x.Domain, string(x.Kind)})
		}
	}
	return out
}

// trust says which certificate devices need for policies that open connections.
func (c *CLI) trust(a api.DecryptionAuthority) {
	fmt.Fprintf(c.Out, "Devices whose connections are opened must trust this certificate, from https://<this firewall>/certificate\n  %s, until %s\n  SHA-256 %s\n", a.Name, stamp(a.Expires), a.Fingerprint)
}

func (c *CLI) showDecryption(ctx context.Context) error {
	var s api.DecryptionStatus
	r, err := c.Client.GetDecryptionStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if s.Running {
		fmt.Fprintf(c.Out, "Running. %d connections open. Since the start %d decrypted, %d checked, %d passed without, %d stopped\n", s.Connections, s.Decrypted, s.Checked, s.Passed, s.Stopped)
	} else {
		fmt.Fprintln(c.Out, "Not running")
	}
	if a := s.Authority; a != nil {
		fmt.Fprintln(c.Out)
		c.trust(*a)
	} else {
		fmt.Fprintln(c.Out, "\nNo certificate for devices yet. To make it: make decryption-certificate")
	}
	if len(s.Learned) == 0 {
		return nil
	}
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "LEFT ALONE\tDEVICE\tUNTIL\tREASON")
		for _, l := range s.Learned {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", learnedHost(l), or(l.Source, "all"), stamp(l.Until), l.Reason)
		}
	})
	return nil
}

func finding(f api.WebFinding) string {
	s := fmt.Sprintf("rule %d (%s) %s", f.Rule, f.Severity, f.Message)
	if f.Field != nil && f.Place != nil {
		s += fmt.Sprintf(", in %s %q", *f.Place, *f.Field)
	}
	return s
}

func (c *CLI) showWebFirewall(ctx context.Context) error {
	var s api.WebFirewallStatus
	r, err := c.Client.GetWebFirewallStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	if !s.Running {
		fmt.Fprintln(c.Out, "Not running")
		return nil
	}
	fmt.Fprintf(c.Out, "Running with the OWASP Core Rule Set %s\n\n", or(s.Rules, "?"))
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SERVICE\tMODE\tINSPECTED\tSUSPICIOUS\tBLOCKED")
		for _, x := range s.Services {
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\n", x.Name, x.Mode, x.Inspected, x.Suspicious, x.Blocked)
		}
	})
	return nil
}

func end(address *string, port *int) string {
	a := or(address, "?")
	if port == nil {
		return a
	}
	if strings.Contains(a, ":") {
		a = "[" + a + "]"
	}
	return fmt.Sprintf("%s:%d", a, *port)
}

// line writes an event on one line.
func line(e api.Event) string {
	at := e.Time.Local().Format(time.DateTime)
	if e.Kind == api.EventKindSystem {
		return at + " " + or(e.Text, "")
	}
	if e.Kind == api.EventKindService {
		part, level := "", ""
		if e.Part != nil {
			part = string(*e.Part)
		}
		if e.Level != nil && *e.Level != api.EventLevelInfo {
			level = strings.ToUpper(string(*e.Level)) + " "
		}
		return fmt.Sprintf("%s %s %s%s: %s", at, part, level, or(e.Name, "-"), or(e.Text, ""))
	}
	if e.Kind == api.EventKindThreat {
		listed := ""
		if e.Listed != nil {
			listed = string(*e.Listed)
		}
		return fmt.Sprintf("%s %-6s %s %s > %s list=%s listed=%s %s", at, "block", or(e.Protocol, "?"), end(e.Source, e.SourcePort), end(e.Destination, e.DestinationPort),
			or(e.List, "?"), listed, or(e.In, "-"))
	}
	action := ""
	if e.Action != nil {
		action = string(*e.Action)
	}
	if e.Kind == api.EventKindWeb {
		s := fmt.Sprintf("%s %-6s %s > %s %s reference=%s", at, action, or(e.Source, "?"), or(e.Service, "?"), or(e.Request, "?"), or(e.Reference, "?"))
		if e.Findings != nil {
			for _, f := range *e.Findings {
				s += "\n    " + finding(f)
			}
		}
		return s
	}
	s := fmt.Sprintf("%s %-6s %s %s > %s policy=%s", at, action, or(e.Protocol, "?"), end(e.Source, e.SourcePort), end(e.Destination, e.DestinationPort), or(e.Policy, "none"))
	if e.App != nil {
		s += " app=" + *e.App
	}
	if e.In != nil || e.Out != nil {
		s += fmt.Sprintf(" %s>%s", or(e.In, "-"), or(e.Out, "-"))
	}
	if e.ServerName != nil {
		s += " server=" + *e.ServerName
	}
	if e.Decryption != nil {
		s += " decryption=" + string(*e.Decryption)
	}
	if e.DecryptionReason != nil {
		s += fmt.Sprintf(" (%s)", *e.DecryptionReason)
	}
	if e.Url != nil {
		s += " url=" + *e.Url
	}
	if e.Signature != nil {
		severity := ""
		if e.Severity != nil {
			severity = " (" + string(*e.Severity) + ")"
		}
		s += fmt.Sprintf(" signature=%s %q%s", or(e.SignatureId, "?"), *e.Signature, severity)
	}
	return s
}

// log shows the latest events, oldest first, like the end of a file.
func (c *CLI) log(ctx context.Context, ws []string) error {
	limit := 40
	q := api.GetEventsParams{Limit: &limit}
	follow := false
	var words []string
	for _, w := range ws {
		k, err := conf.Pick(w, []string{"follow", "connection", "ips", "policy", "malware", "threat", "web", "system", "service"})
		switch {
		case err != nil:
			words = append(words, w)
		case k == "follow":
			follow = true
		default:
			kind := api.EventKind(k)
			q.Kind = &kind
		}
	}
	q.Search, q.Sort = searchText(words)
	if follow && q.Sort != nil {
		return errors.New("new entries come in the order of time: leave out follow or sort")
	}
	if !follow {
		_, err := c.events(ctx, &q)
		return err
	}
	var stop <-chan struct{}
	if c.typed != nil {
		fmt.Fprintln(c.Out, "Press Enter to stop")
		stop = c.typed()
	}
	var last int64
	for {
		newest, err := c.events(ctx, &q)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			// Such as while the service restarts. Keep trying.
			fmt.Fprintln(c.Out, err)
			if stop == nil {
				return err
			}
		}
		last = max(last, newest)
		q.After, limit = &last, 1000
		select {
		case <-ctx.Done():
			return nil
		case <-stop:
			return nil
		case <-time.After(followEvery):
		}
	}
}

// events prints what q finds, oldest first, and returns the highest number.
func (c *CLI) events(ctx context.Context, q *api.GetEventsParams) (int64, error) {
	var s []api.Event
	r, err := c.Client.GetEvents(ctx, q)
	if err := read(r, err, &s); err != nil {
		return 0, err
	}
	for _, e := range slices.Backward(s) {
		fmt.Fprintln(c.Out, line(e))
	}
	if len(s) > 0 {
		return s[0].Id, nil
	}
	if q.After == nil {
		fmt.Fprintln(c.Out, "Nothing is logged")
	}
	return 0, nil
}

// learnedHost names a server, with its address where the entry is only about that.
func learnedHost(l api.DecryptionRefusal) string {
	if a := or(l.Address, ""); a != "" && a != l.Host {
		return l.Host + " at " + a
	}
	return l.Host
}

func (c *CLI) showAntivirus(ctx context.Context) error {
	var s api.AntivirusStatus
	r, err := c.Client.GetAntivirusStatus(ctx)
	if err := read(r, err, &s); err != nil {
		return err
	}
	switch {
	case !s.Active:
		fmt.Fprintln(c.Out, "Not running, because no policy scans downloads")
		return nil
	case !s.Ready:
		fmt.Fprintln(c.Out, "The scanner does not answer yet. See: show modules")
	default:
		fmt.Fprintf(c.Out, "Running. ClamAV %s", or(s.Version, "?"))
		if s.SignaturesFrom != nil {
			fmt.Fprintf(c.Out, " with signatures of %s (%s)", s.SignaturesFrom.Local().Format(time.DateTime), or(s.Signatures, "?"))
		}
		fmt.Fprintln(c.Out)
	}
	fmt.Fprintf(c.Out, "Since the start %d files scanned, %d with malware, of these %d stopped. %d skipped, %d without a verdict\n", s.Scanned, s.Found, s.Stopped, s.Skipped, s.Failed)
	return nil
}
