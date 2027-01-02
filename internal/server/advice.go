package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/alert"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/report"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

const (
	// enoughTime has to be on record before a policy counts as unused.
	enoughTime = 7 * 24 * time.Hour
	// fewPorts is what a policy without a service may use and still be called too wide.
	fewPorts = 4
	// oftenRefused is no longer somebody trying once.
	oftenRefused = 20
	// mailHour is when the report goes out.
	mailHour = 7
)

func (s *Server) GetReportAdvice(_ context.Context, r api.GetReportAdviceRequestObject) (api.GetReportAdviceResponseObject, error) {
	span := "week"
	if r.Params.Range != nil {
		if !r.Params.Range.Valid() {
			return nil, fail(http.StatusBadRequest, "There is no range %q", *r.Params.Range)
		}
		span = string(*r.Params.Range)
	}
	return api.GetReportAdvice200JSONResponse(s.advice(s.engine.Effective(), span, time.Now())), nil
}

// quoted writes a value for a search.
func quoted(field, v string) string {
	if v == "" {
		v = search.None
	}
	if strings.Contains(v, " ") {
		v = `"` + v + `"`
	}
	return field + ":" + v
}

func many(n int64, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

func (s *Server) advice(c model.Config, span string, now time.Time) []api.ReportAdvice {
	out := []api.ReportAdvice{}
	since, ok := s.Reports.store.Since()
	if !ok || !model.Reports(c) {
		return out
	}
	label := s.labels(c)
	title := func(by, key string) string {
		if t := label(by, key); t != "" {
			return t
		}
		return key
	}
	read := func(kind, search string, by ...string) []report.List {
		return s.Reports.store.Read(report.Query{Range: span, Kind: kind, Search: search, By: by, Limit: 200, Category: categories(c)}, now).Lists
	}
	add := func(kind api.ReportAdviceKind, i api.ReportAdviceImportance, title, text, search, policy string, rule *api.TrafficRule) {
		a := api.ReportAdvice{Kind: kind, Importance: i, Title: title, Text: text, Rule: rule}
		if search != "" {
			a.Search = &search
		}
		if policy != "" {
			a.Policy = &policy
		}
		out = append(out, a)
	}
	block, allow := api.TrafficRuleActionBlock, api.TrafficRuleActionAllow
	// Both zones have to be known to make a rule.
	rule := func(action api.TrafficRuleAction, from, to string) *api.TrafficRule {
		if from == "" || to == "" || from == report.Others || to == report.Others {
			return nil
		}
		return &api.TrafficRule{Action: action, From: from, To: to}
	}

	lists := read(report.Connections, "", "policy", "policy+port", "app", "device")
	used, ports := map[string]report.Row{}, map[string][]string{}
	for _, w := range lists[0].Rows {
		used[w.Key] = w
	}
	for _, w := range lists[1].Rows {
		p, port, _ := strings.Cut(w.Key, report.Between)
		ports[p] = append(ports[p], port)
	}
	// A list that was cut short does not tell how many ports there were.
	whole := lists[1].Total <= len(lists[1].Rows)
	for _, p := range c.Policies {
		// The reports know a policy by what it decided, and published services by their own log.
		if model.Bool(p.Disabled) || p.To == model.Firewall || p.Action == api.PolicyActionContinue || p.Action == api.PolicyActionApply || p.SendTo != nil && model.Str(p.SendTo.Pool)+model.Str(p.SendTo.ReverseProxy) != "" {
			continue
		}
		w, seen := used[p.Name]
		l := ports[p.Name]
		// Only the longer ranges have the time that it takes to tell.
		if !seen && span != "hour" && span != "day" && now.Sub(since) >= enoughTime {
			add(api.ReportAdviceKindUnusedPolicy, api.ReportAdviceImportanceLow, "Policy "+p.Name+" is not used", "Nothing matched it in this time. If it is not for something rare, turn it off and delete it later.", "", p.Name, nil)
			continue
		}
		if !seen || p.Action != api.PolicyActionAllow || len(model.List(p.Services))+len(model.List(p.Apps)) > 0 {
			continue
		}
		if whole && len(l) > 0 && len(l) <= fewPorts && w.Count.Count >= oftenRefused && !slices.Contains(l, report.Others) {
			slices.Sort(l)
			add(api.ReportAdviceKindWidePolicy, api.ReportAdviceImportanceMedium, "Policy "+p.Name+" allows more than is used",
				"It allows every service, but only "+strings.Join(l, ", ")+" was used. Name these services in the policy, so nothing else gets through.", quoted("policy", p.Name), p.Name, nil)
		}
	}

	for _, w := range read(report.Connections, "action:blocked policy:none -direction:in -direction:firewall", "from+to+port")[0].Rows {
		k := strings.Split(w.Key, report.Between)
		if w.Count.Count < oftenRefused || k[2] == "" || k[2] == report.Others {
			continue
		}
		r := rule(allow, k[0], k[1])
		if r == nil {
			continue
		}
		r.Port = &k[2]
		if !strings.HasPrefix(k[2], "tcp ") && !strings.HasPrefix(k[2], "udp ") {
			r = nil
		}
		add(api.ReportAdviceKindNoPolicy, api.ReportAdviceImportanceMedium, fmt.Sprintf("%s from %s to %s is refused again and again", k[2], k[0], k[1]),
			fmt.Sprintf("%s from %s found no policy that allows it. If something does not work there, allow it. Otherwise find out what tries.", many(w.Count.Count, "connection", "connections"), many(int64(w.Devices), "device", "devices")),
			strings.Join([]string{"action:blocked policy:none", quoted("from", k[0]), quoted("to", k[1]), quoted("port", k[2])}, " "), "", r)
	}

	outside := func(search, by string, each func(key, from, to, where string, w report.Row)) {
		n := 0
		for _, w := range read(report.Connections, "action:allow "+search, by+"+from+to")[0].Rows {
			k := strings.Split(w.Key, report.Between)
			if n++; n > 10 {
				return
			}
			each(k[0], k[1], k[2], strings.Join([]string{"action:allow", quoted(by, k[0]), quoted("from", k[1]), quoted("to", k[2])}, " "), w)
		}
	}
	for _, app := range []string{"dns-encrypted", "dns"} {
		outside("direction:out app:"+app, "app", func(_, from, to, where string, w report.Row) {
			r := rule(block, from, to)
			if r != nil {
				r.App = &app
			}
			name := "Devices ask DNS servers on the internet"
			if app == "dns-encrypted" {
				name = "Devices ask encrypted DNS servers on the internet"
			}
			add(api.ReportAdviceKindOutsideDns, api.ReportAdviceImportanceMedium, name,
				fmt.Sprintf("%s in %s do not ask this firewall, so DNS filtering and your own names do not work for them. When this is blocked, most devices go back to the firewall.", many(int64(w.Devices), "device", "devices"), from), where, "", r)
		})
	}
	for _, app := range []string{"telnet", "ftp"} {
		outside("direction:out app:"+app, "app", func(_, from, to, where string, w report.Row) {
			r := rule(block, from, to)
			if r != nil {
				r.App = &app
			}
			add(api.ReportAdviceKindNotEncrypted, api.ReportAdviceImportanceHigh, title("app", app)+" sends passwords without encryption",
				fmt.Sprintf("%s used it from %s to %s. Everyone on the way can read along.", many(int64(w.Devices), "device", "devices"), from, to), where, "", r)
		})
	}
	outside("direction:out category:file-sharing", "app", func(app, from, to, where string, w report.Row) {
		r := rule(block, from, to)
		if r != nil {
			r.App = &app
		}
		add(api.ReportAdviceKindRiskyApp, api.ReportAdviceImportanceHigh, title("app", app)+" is used", fmt.Sprintf("%s in %s share files with strangers. Block it unless you know about it.", many(int64(w.Devices), "device", "devices"), from), where, "", r)
	})
	for _, kind := range []string{"remote-access", "vpn"} {
		outside("direction:out category:"+kind, "app", func(app, from, to, where string, w report.Row) {
			if app == "ssh" {
				return
			}
			r := rule(block, from, to)
			if r != nil {
				r.App = &app
			}
			text := "It lets somebody outside control a device here."
			if kind == "vpn" {
				text = "What goes through it can't be checked or filtered here."
			}
			add(api.ReportAdviceKindRiskyApp, api.ReportAdviceImportanceMedium, title("app", app)+" is used", fmt.Sprintf("%s in %s use it. %s Block it unless you know about it.", many(int64(w.Devices), "device", "devices"), from, text), where, "", r)
		})
	}

	var all, unknown int64
	for _, w := range lists[2].Rows {
		n := w.Sent + w.Received
		all += n
		if w.Key == apps.Unknown {
			unknown = n
		}
	}
	if all > 0 && unknown*5 > all {
		add(api.ReportAdviceKindUnknownTraffic, api.ReportAdviceImportanceMedium, "Much of the traffic is not recognised", fmt.Sprintf("%d%% of the traffic belongs to no known app. Look at the devices and servers behind it.", unknown*100/all), "app:unknown", "", nil)
	}
	for _, w := range read(report.Connections, "decryption:passed", "reason")[0].Rows {
		if w.Count.Count >= oftenRefused && w.Key != "" && w.Key != report.Others {
			add(api.ReportAdviceKindNotInspected, api.ReportAdviceImportanceLow, "Some encrypted connections were not inspected", fmt.Sprintf("%s passed without SSL inspection. Reason: %s", many(w.Count.Count, "connection", "connections"), w.Key), "decryption:passed "+quoted("reason", w.Key), "", nil)
		}
	}
	if now.Sub(since) > 3*24*time.Hour && lists[3].Total <= len(lists[3].Rows) {
		for _, w := range lists[3].Rows {
			if w.Key != "" && w.Key != report.Others && now.Sub(w.First) < 24*time.Hour && span != "hour" && span != "day" {
				add(api.ReportAdviceKindNewDevice, api.ReportAdviceImportanceMedium, title("device", w.Key)+" is new", "This device was not seen before in this time. Make sure that you know it.", quoted("device", w.Key), "", nil)
			}
		}
	}
	rank := map[api.ReportAdviceImportance]int{api.ReportAdviceImportanceHigh: 0, api.ReportAdviceImportanceMedium: 1, api.ReportAdviceImportanceLow: 2}
	slices.SortStableFunc(out, func(a, b api.ReportAdvice) int { return rank[a.Importance] - rank[b.Importance] })
	return out
}

func size(n int64) string {
	v, units := float64(n), []string{"B", "kB", "MB", "GB", "TB"}
	i := 0
	for v >= 1000 && i < len(units)-1 {
		v, i = v/1000, i+1
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// letter writes the report as text.
func (s *Server) letter(c model.Config, span string, now time.Time) string {
	label := s.labels(c)
	var b strings.Builder
	x := s.Reports.store.Read(report.Query{Range: span, Search: "action:allow", By: []string{"site", "app", "device"}, Limit: 10, Category: categories(c)}, now)
	stopped := s.Reports.store.Read(report.Query{Range: span, Search: "action:blocked", By: []string{"site", "device"}, Limit: 5}, now)
	attacks := s.Reports.store.Read(report.Query{Range: span, Kind: report.Attacks, By: []string{"detail"}, Limit: 5}, now)
	fmt.Fprintf(&b, "Report of the firewall %s, %s to %s\n\n", c.System.Hostname, x.From.Local().Format("2 January 2006"), now.Format("2 January 2006"))
	fmt.Fprintf(&b, "%s, %s sent and %s received.\n%s blocked. %s.\n", many(x.Total.Count, "connection", "connections"), size(x.Total.Sent), size(x.Total.Received), many(stopped.Total.Count, "connection", "connections"), many(attacks.Total.Count, "alert about an attack", "alerts about attacks"))
	list := func(title string, l report.List, bytes bool) {
		if len(l.Rows) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s\n", title)
		for _, w := range l.Rows {
			name := label(l.By, w.Key)
			switch {
			case w.Key == "":
				name = "Not known"
			case w.Key == report.Others:
				name = "Others"
			case name == "":
				name = w.Key
			}
			n := many(w.Count.Count, "time", "times")
			if bytes {
				n = size(w.Sent + w.Received)
			}
			fmt.Fprintf(&b, "  %-40s %s\n", name, n)
		}
	}
	list("Most used websites", x.Lists[0], true)
	list("Most used apps", x.Lists[1], true)
	list("Busiest devices", x.Lists[2], true)
	list("Blocked most", stopped.Lists[0], false)
	list("Devices that were blocked most", stopped.Lists[1], false)
	list("Attacks", attacks.Lists[0], false)
	stored, _ := s.engine.Running()
	if l := s.openFindings(stored); len(l) > 0 {
		b.WriteString("\nSecurity check\n")
		for _, f := range l[:min(len(l), 5)] {
			fmt.Fprintf(&b, "  %s. %s\n", f.Title, f.Text)
		}
	}
	if l := s.advice(c, span, now); len(l) > 0 {
		b.WriteString("\nWorth a look\n")
		for _, a := range l[:min(len(l), 10)] {
			fmt.Fprintf(&b, "  %s. %s\n", a.Title, a.Text)
		}
	}
	return b.String()
}

func (s *Server) sendReport(ctx context.Context, c model.Config, now time.Time) error {
	name := model.Str(c.Reporting.Email)
	l := model.List(c.Alerts)
	i := slices.IndexFunc(l, func(a api.AlertTarget) bool { return a.Name == name })
	if i < 0 {
		return fmt.Errorf("there is no alert named %q", name)
	}
	span := every(c)
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return alert.Mail(ctx, l[i], fmt.Sprintf("Report of the last %s from %s", span, c.System.Hostname), s.letter(c, span, now))
}

func every(c model.Config) string {
	if e := c.Reporting.Every; e != nil && *e != "" {
		return string(*e)
	}
	return "week"
}

func (s *Server) SendReport(ctx context.Context, _ api.SendReportRequestObject) (api.SendReportResponseObject, error) {
	c := s.engine.Effective()
	if !model.Reports(c) || model.Str(c.Reporting.Email) == "" {
		return nil, fail(http.StatusConflict, "Turn on reporting, choose an alert that sends email, and commit first")
	}
	if err := s.sendReport(ctx, c, time.Now()); err != nil {
		return nil, fail(http.StatusBadGateway, "Not sent: %v", err)
	}
	return api.SendReport204Response{}, nil
}

// due returns when the latest report should have gone out.
func due(every string, now time.Time) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), mailHour, 0, 0, 0, now.Location())
	back := func() { t = t.AddDate(0, 0, -1) }
	if t.After(now) {
		back()
	}
	for every == "week" && t.Weekday() != time.Monday || every == "month" && t.Day() != 1 {
		back()
	}
	return t
}

// reportDue is due, or when the last time range for the report began.
func reportDue(c model.Config, now time.Time) time.Time {
	if l := model.List(c.Reporting.During); len(l) > 0 {
		w, _ := model.Around(c, l, now)
		return w.From
	}
	return due(every(c), now)
}

// mailReport sends the report when it is time.
func (s *Server) mailReport(ctx context.Context, c model.Config) {
	r, now := s.Reports, time.Now()
	if model.Str(c.Reporting.Email) == "" || now.Before(r.retry) || s.Cluster != nil && !s.Cluster.Leads() {
		return
	}
	st, err := os.Stat(r.mailed)
	if err == nil && !st.ModTime().Before(reportDue(c, now)) {
		return
	}
	// The first one waits until it is time.
	if err == nil {
		if err := s.sendReport(ctx, c, now); err != nil {
			slog.Error("the report was not sent", "error", err)
			r.retry = now.Add(time.Hour)
			return
		}
	}
	if err := os.WriteFile(r.mailed, nil, 0o600); err != nil {
		slog.Error("the time of the report is not saved", "error", err)
		r.retry = now.Add(24 * time.Hour)
		return
	}
	_ = os.Chtimes(r.mailed, now, now)
}
