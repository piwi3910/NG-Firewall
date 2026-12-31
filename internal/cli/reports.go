package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/conf"
)

// reportViews are the reports, with what each counts by.
var reportViews = []struct {
	word, help string
	by         api.ReportField
	kind       api.ReportKind
	search     string
}{
	{"websites", "Most used websites", api.ReportFieldSite, api.ReportKindConnection, "-site:none"},
	{"apps", "Most used apps", api.ReportFieldApp, api.ReportKindConnection, ""},
	{"devices", "Busiest devices", api.ReportFieldDevice, api.ReportKindConnection, "-device:none"},
	{"users", "Users whose devices were busiest", api.ReportFieldUser, api.ReportKindConnection, "-user:none"},
	{"policies", "What each policy decided", api.ReportFieldPolicy, api.ReportKindConnection, ""},
	{"ports", "Protocols and ports", api.ReportFieldPort, api.ReportKindConnection, ""},
	{"countries", "Countries on the other side", api.ReportFieldCountry, api.ReportKindConnection, "-country:none"},
	{"blocked", "Ports that were blocked most", api.ReportFieldPort, api.ReportKindConnection, "action:blocked"},
	{"inspection", "What SSL inspection did, and why it left some alone", api.ReportFieldReason, api.ReportKindConnection, "-decryption:none"},
	{"attacks", "Alerts of intrusion prevention", api.ReportFieldDetail, api.ReportKindAttack, ""},
	{"threats", "Lists of threat blocking that stopped something", api.ReportFieldDetail, api.ReportKindThreat, ""},
	{"services", "Requests to published services", api.ReportFieldService, api.ReportKindRequest, ""},
}

var reportRanges = []Option{{"hour", "The last hour"}, {"day", "The last 24 hours"}, {"week", "The last seven days"}, {"month", "The last month"}, {"quarter", "The last three months"}, {"year", "The last year"}}

// reportCommands completes: show report websites week device:tablet.
func reportCommands() []command {
	ranges := func(search bool) []command {
		var out []command
		for _, o := range reportRanges {
			r := leaf(o.Word, o.Help)
			if search {
				r.args = func(*CLI, []string) []Option {
					return []Option{{"<text>", "Only what has this in it, or in one field, such as device:tablet, category:video or -app:netflix"}}
				}
			}
			out = append(out, r)
		}
		return out
	}
	out := []command{{word: "suggestions", help: "What stands out, and rules to consider", next: ranges(false)}}
	for _, v := range reportViews {
		out = append(out, command{word: v.word, help: v.help, next: ranges(true)})
	}
	return out
}

func (c *CLI) showReport(ctx context.Context, ws []string) error {
	words := []string{"suggestions"}
	for _, v := range reportViews {
		words = append(words, v.word)
	}
	what, err := conf.Pick(cmp.Or(arg(ws, 0), "websites"), words)
	if err != nil {
		return err
	}
	span := "day"
	if what == "suggestions" {
		span = "week"
	}
	rest := ws[min(1, len(ws)):]
	if len(rest) > 0 {
		names := make([]string, len(reportRanges))
		for i, o := range reportRanges {
			names[i] = o.Word
		}
		if k, err := conf.Pick(rest[0], names); err == nil {
			span, rest = k, rest[1:]
		}
	}
	past := api.ReportRange(span)
	if what == "suggestions" {
		return c.showSuggestions(ctx, past)
	}
	v := reportViews[slices.Index(words, what)-1]
	search := strings.TrimSpace(v.search + " " + strings.Join(rest, " "))
	limit := 30
	var t api.TrafficReport
	r, err := c.Client.GetTrafficReport(ctx, &api.GetTrafficReportParams{Range: &past, Kind: &v.kind, By: &[]api.ReportField{v.by}, Search: &search, Limit: &limit})
	if err := read(r, err, &t); err != nil {
		return err
	}
	if !t.Enabled {
		fmt.Fprintln(c.Out, "Reporting is off. Turn it on with: set reporting enabled")
	}
	if len(t.Lists) == 0 || len(t.Lists[0].Rows) == 0 {
		fmt.Fprintln(c.Out, "Nothing is on record.")
		return nil
	}
	c.table(func(w io.Writer) {
		fmt.Fprintf(w, "%s\tNAME\tTIMES\tBLOCKED\tRECEIVED\tSENT\tDEVICES\tLAST SEEN\n", strings.ToUpper(string(v.by)))
		for _, x := range t.Lists[0].Rows {
			key := x.Key
			switch key {
			case "":
				key = "none"
			case "*":
				key = "others"
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\t%d\t%s\n", key, or(x.Label, "-"), x.Count, x.Blocked, size(x.ReceivedBytes), size(x.SentBytes), x.Devices, stamp(x.Last))
		}
	})
	if n := t.Lists[0].Total - len(t.Lists[0].Rows); n > 0 {
		fmt.Fprintf(c.Out, "%d more are not shown.\n", n)
	}
	if v.by == api.ReportFieldCountry {
		fmt.Fprintln(c.Out, "IP Geolocation by DB-IP, https://db-ip.com")
	}
	return nil
}

func (c *CLI) showSuggestions(ctx context.Context, past api.ReportRange) error {
	var l []api.ReportAdvice
	r, err := c.Client.GetReportAdvice(ctx, &api.GetReportAdviceParams{Range: &past})
	if err := read(r, err, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(c.Out, "Nothing stands out.")
	}
	for _, a := range l {
		fmt.Fprintf(c.Out, "[%s] %s\n    %s\n", a.Importance, a.Title, a.Text)
		if a.Search != nil {
			fmt.Fprintf(c.Out, "    See: show report devices %s %s\n", past, *a.Search)
		}
	}
	return nil
}
