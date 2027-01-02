package server

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/report"
	"github.com/azrtydxb/Kuvryn-Guard/internal/telemetry"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

const tablet = "02:00:00:00:00:05"

func home() *directory {
	return &directory{
		inside: []diag.Inside{{Interface: "b0", Network: netip.MustParsePrefix("192.168.1.0/24"), Own: netip.MustParseAddr("192.168.1.1")}},
		name: func(a string) (string, string) {
			if a == "192.168.1.5" {
				return "Tablet", tablet
			}
			return "", ""
		},
		users: map[string]string{tablet: "emma"}, zones: map[string]string{"b0": "inside", "a0": "outside"},
	}
}

func flowTo(host string, port uint16) telemetry.Flow {
	a, b := netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("198.51.100.7")
	now := time.Now()
	return telemetry.Flow{
		Tuple:  telemetry.Tuple{Protocol: 6, Source: a, Dest: b, SourcePort: 5000, DestPort: port},
		Reply:  telemetry.Tuple{Protocol: 6, Source: b, Dest: netip.MustParseAddr("203.0.113.2"), SourcePort: port, DestPort: 5000},
		Policy: "inside-to-internet", App: "web", Host: host, Action: "allow", In: "b0", Out: "a0",
		Began: now, Start: now, End: now, Delta: [2]telemetry.Count{{Packets: 1, Bytes: 100}, {Packets: 2, Bytes: 900}},
	}
}

func TestFlowsInReport(t *testing.T) {
	s, _, _ := newServer(t)
	r := s.Reports
	r.store.Keep(90)
	r.who.Store(home())
	f := flowTo("www.films.co.uk", 443)
	r.Flow(f)
	f.Start = f.End.Add(time.Second) // the same connection a minute later
	r.Flow(f)
	f = flowTo("secret.example", 443)
	f.Action = "reject"
	r.Flow(f)
	q := report.Query{Range: "day", Search: "device:tablet", By: []string{"site", "user", "from+to", "port", "direction"}}
	x := r.store.Read(q, time.Now())
	if x.Total != (report.Count{Count: 1, Sent: 200, Received: 1800}) {
		t.Errorf("%+v", x.Total)
	}
	for i, want := range []string{"films.co.uk", "emma", "inside\toutside", "tcp 443", "out"} {
		if l := x.Lists[i].Rows; len(l) != 1 || l[0].Key != want {
			t.Errorf("%+v instead of %s", l, want)
		}
	}
	d := home()
	d.noSites = true
	r.who.Store(d)
	e := api.Event{Source: model.Ptr("192.168.1.5"), Destination: model.Ptr("198.51.100.7"), ServerName: model.Ptr("www.films.co.uk")}
	r.Describe(&e)
	if e.ServerName != nil || e.Site != nil || model.Str(e.DeviceName) != "Tablet" || *e.Direction != "out" {
		t.Errorf("%+v", e)
	}
	r.Flow(flowTo("private.example", 443))
	if n := r.store.Read(report.Query{Range: "day", Search: "private"}, time.Now()).Total.Count; n != 0 {
		t.Error("the website is on record")
	}
}

func TestProxyLines(t *testing.T) {
	r, ok := parseProxy("ngfw service=shop source=198.51.100.7 method=GET host=a b path=/ status=403 server=x ms=1 sent=7 path=/x status=200 server=<NOSRV> ms=0 sent=73")
	if !ok || r.Service != "shop" || r.Status != "200" || r.Received != 73 {
		t.Errorf("%+v", r)
	}
	r, ok = parseProxy(`ngfw service=wiki source=198.51.100.7 method=GET host=a sent=7 user="x" path=/ status=200 server=one ms=1 sent=73 user="ann"`)
	if !ok || r.Service != "wiki" || r.Received != 73 {
		t.Errorf("a visitor who signed in: %+v %v", r, ok)
	}
	r, ok = parseProxy("<30>ngfw service=mail source=::1 server=a ms=5 received=10 sent=20 end=--")
	if !ok || r.Sent != 10 || r.Received != 20 {
		t.Errorf("%+v", r)
	}
	if _, ok := parseProxy("kvguard started"); ok {
		t.Error("not a request")
	}
}

func TestDue(t *testing.T) {
	now := time.Date(2026, 3, 4, 6, 0, 0, 0, time.UTC) // a Wednesday
	for every, want := range map[string]string{"day": "2026-03-03", "week": "2026-03-02", "month": "2026-03-01"} {
		if got := due(every, now); got.Format(time.DateOnly) != want || got.Hour() != mailHour {
			t.Errorf("%s: %s", every, got)
		}
	}
}

func TestReportFollowsATimeRange(t *testing.T) {
	c := model.Config{Reporting: &api.Reporting{During: &[]string{"first"}}, TimeRanges: &[]api.TimeRange{{Name: "first", Periods: []api.TimePeriod{
		{Name: "x", Days: &[]api.TimePeriodDays{"monday"}, Weeks: &[]api.TimePeriodWeeks{"first"}, Start: model.Ptr("08:00"), End: model.Ptr("09:00")}}}}}
	// Also when the firewall was off at that time.
	if got := reportDue(c, time.Date(2026, 3, 4, 6, 0, 0, 0, time.UTC)).Format("2006-01-02 15:04"); got != "2026-03-02 08:00" {
		t.Error(got)
	}
}

func rule(c *model.Config, t *testing.T, r api.TrafficRule) *ruleMaker {
	t.Helper()
	m := &ruleMaker{rule: r, called: "Emma's tablet", local: true}
	if err := m.change(c); err != nil {
		t.Fatal(err)
	}
	model.Normalize(c)
	if p := model.Validate(*c); len(p) > 0 {
		t.Fatal(p)
	}
	return m
}

func TestRuleFromTraffic(t *testing.T) {
	s, _, _ := newServer(t)
	c := model.Clone(s.engine.View())
	c.Policies = append([]api.Policy{{Name: "no-web", From: "inside", To: "outside", Action: api.PolicyActionDeny, Apps: &[]string{"web"}, Disabled: model.Ptr(true)}}, c.Policies...)
	block := api.TrafficRule{Action: "block", From: "inside", To: "outside", Device: model.Ptr(tablet), Site: model.Ptr("films.example")}
	a := rule(&c, t, block)
	block.Site = model.Ptr("games.example")
	b := rule(&c, t, block)
	if !a.made || b.made || a.policy != b.policy {
		t.Errorf("%+v %+v", a, b)
	}
	var made api.Policy
	i := slices.IndexFunc(c.Policies, func(p api.Policy) bool { made = p; return p.Name == a.policy })
	if i < 0 || len(*made.Apps) != 2 || made.Action != api.PolicyActionReject || len(c.Devices) != 1 || c.Devices[0].Name != "Emma-s-tablet" {
		t.Errorf("%d %+v", i, made)
	}
	if n := slices.IndexFunc(c.Policies, func(p api.Policy) bool { return p.Name == "inside-to-internet" }); n < i {
		t.Error("the rule comes too late")
	}
	// The websites are apps of their own now, and a policy about all websites still means them.
	n := slices.IndexFunc(c.Policies, func(p api.Policy) bool { return p.Name == "no-web" })
	if len(*c.Policies[n].Apps) != 3 {
		t.Error(*c.Policies[n].Apps)
	}
	// Allowing it afterwards has to win, and blocking once more too.
	block.Action = "allow"
	x := rule(&c, t, block)
	block.Action = "block"
	y := rule(&c, t, block)
	if !x.made || !y.made || c.Policies[1].Name != y.policy || c.Policies[2].Name != x.policy {
		t.Errorf("%+v %+v", x, y)
	}
	rule(&c, t, api.TrafficRule{Action: "allow", From: "inside", To: "outside", Port: model.Ptr("tcp 443"), Address: model.Ptr("198.51.100.7")})
	rule(&c, t, api.TrafficRule{Action: "allow", From: "outside", To: "inside", Incoming: model.Ptr(true), Device: model.Ptr("192.168.1.9"), Port: model.Ptr("udp 41999")})
	if p := c.Policies[len(c.Policies)-1]; p.Destinations == nil || p.Sources != nil {
		t.Errorf("%+v", p)
	}
	for _, r := range []api.TrafficRule{
		{Action: "block", From: "inside", To: "outside"},
		{Action: "block", From: "inside", To: "nowhere", App: model.Ptr("web")},
		{Action: "block", From: "inside", To: "outside", App: model.Ptr("made-up")},
		{Action: "block", From: "inside", To: "outside", Port: model.Ptr("tcp x")},
	} {
		if err := (&ruleMaker{rule: r}).change(&c); err == nil {
			t.Errorf("%+v was taken", r)
		}
	}
}

func TestBlockAtOnce(t *testing.T) {
	s, _, local := newServer(t)
	s.Reports.store.Called(tablet, "Tablet", time.Now())
	conn := func(port int) diag.Tracked {
		return diag.Tracked{Protocol: "tcp", Source: netip.MustParseAddr("192.168.1.5"), Dest: netip.MustParseAddr("198.51.100.7"), SrcPort: port, DstPort: 443}
	}
	for port, host := range map[int]string{5000: "www.films.example", 5001: "school.example", 5002: "notfilms.example"} {
		k := traffic.Conn{Protocol: "tcp", Source: "192.168.1.5", Dest: "198.51.100.7", SrcPort: port, DstPort: 443}
		s.Traffic.Own(k, "inside-to-internet", "allow", "b0", "a0", "web")
		s.Traffic.Named(k, host)
	}
	var ended, refused []diag.Tracked
	s.Cut = func(_ context.Context, match func(diag.Tracked) bool) ([]diag.Tracked, error) {
		for _, p := range []int{5000, 5001, 5002} {
			if match(conn(p)) {
				ended = append(ended, conn(p))
			}
		}
		return ended, nil
	}
	s.Refuse = func(_ context.Context, l []diag.Tracked) error { refused = l; return nil }
	before := s.engine.Draft()
	c := before.Config
	c.System.Hostname = "not-yet"
	if _, err := s.engine.SetDraft(before.Revision, c); err != nil {
		t.Fatal(err)
	}
	local.do("POST", "/policies/from-traffic", "", `{"action":"block","from":"inside","to":"outside","site":"films.example","apply":true}`, 200)
	now := s.engine.View()
	if now.System.Hostname != "kvguard" || s.engine.Draft().Config.System.Hostname != "not-yet" {
		t.Error("the other change in the draft was committed or lost")
	}
	if len(now.Policies) != 2 || len(s.engine.Draft().Config.Policies) != 2 || now.Policies[0].Action != api.PolicyActionReject {
		t.Errorf("%+v", now.Policies)
	}
	if len(ended) != 1 || ended[0].SrcPort != 5000 || len(refused) != 1 {
		t.Errorf("ended %+v", ended)
	}
	// Once more changes nothing, and is no error.
	local.do("POST", "/policies/from-traffic", "", `{"action":"block","from":"inside","to":"outside","site":"films.example","apply":true}`, 200)
	// Without apply, only the draft has it.
	local.do("POST", "/policies/from-traffic", "", `{"action":"allow","from":"inside","to":"outside","app":"ntp"}`, 200)
	if len(s.engine.View().Policies) != 2 || len(s.engine.Draft().Config.Policies) != 3 {
		t.Error("the rule is not only in the draft")
	}
}

func TestAdvice(t *testing.T) {
	s, _, local := newServer(t)
	r, now := s.Reports, time.Now()
	r.store.Keep(90)
	r.who.Store(home())
	add := func(at time.Time, n int64, set func(k *report.Key)) {
		var k report.Key
		k[report.Kind], k[report.Direction], k[report.Device], k[report.From], k[report.To], k[report.Action] = report.Connections, "out", tablet, "inside", "outside", "allow"
		set(&k)
		r.store.Add(at, k, report.Count{Count: n, Received: 10})
	}
	add(now.AddDate(0, 0, -20), 1, func(k *report.Key) { k[report.App] = "web" })
	add(now, 50, func(k *report.Key) {
		k[report.Policy], k[report.Port], k[report.App] = "inside-to-internet", "tcp 443", "web"
	})
	add(now, 50, func(k *report.Key) { k[report.Port], k[report.Action] = "tcp 8883", "blocked" })
	add(now, 5, func(k *report.Key) { k[report.App] = "telnet" })
	add(now, 5, func(k *report.Key) { k[report.App] = "bittorrent" })
	add(now, 5, func(k *report.Key) { k[report.App] = "dns" })
	c := model.Clone(s.engine.View())
	c.Policies = append(c.Policies, api.Policy{Name: "old", From: "outside", To: "inside", Action: api.PolicyActionAllow})
	found := map[api.ReportAdviceKind]api.ReportAdvice{}
	for _, a := range s.advice(c, "month", now) {
		found[a.Kind] = a
	}
	for _, k := range []api.ReportAdviceKind{"unused-policy", "wide-policy", "no-policy", "not-encrypted", "risky-app", "outside-dns"} {
		if _, ok := found[k]; !ok {
			t.Errorf("nothing about %s in %+v", k, found)
		}
	}
	if a := found["no-policy"]; a.Rule == nil || model.Str(a.Rule.Port) != "tcp 8883" || r.store.Read(report.Query{Range: "month", Search: model.Str(a.Search)}, now).Total.Count != 50 {
		t.Errorf("%+v", a)
	}
	if s.letter(c, "month", now) == "" {
		t.Error("no letter")
	}
	local.do("GET", "/reports/traffic?range=week&by=site&by=device", "", "", 200)
	local.do("GET", "/reports/advice", "", "", 200)
	local.do("GET", "/reports/traffic?by=colour", "", "", 400)
}
