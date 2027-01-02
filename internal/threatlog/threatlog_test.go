package threatlog

import (
	"net/netip"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

type home struct{}

func (home) Local(a netip.Addr) bool { return a.IsPrivate() }
func (home) Name(a netip.Addr) (string, string) {
	if a.String() == "192.168.1.20" {
		return "tv", "02:00:00:00:00:20"
	}
	return "", ""
}
func (home) Country(a netip.Addr) string {
	if a.IsPrivate() {
		return ""
	}
	return "NL"
}

func reader() Reader {
	return Reader{home{}, func(id string) string { return map[string]string{"7": "malware"}[id] }, func(r string) bool { return r == "Malware" }}
}

func p[T any](v T) *T { return &v }

var now = time.Date(2027, 1, 2, 12, 30, 0, 0, time.UTC)

func TestRead(t *testing.T) {
	const tv, bad = "192.168.1.20", "198.51.100.9"
	for name, x := range map[string]struct {
		e    api.Event
		want string // source, blocked, title, device, remote, outward
	}{
		"ips":        {api.Event{Kind: "ips", Action: p(api.EventActionAlert), Signature: p("Bad"), SignatureId: p("7"), Source: p(tv), Destination: p(bad)}, "ips false Bad 192.168.1.20 198.51.100.9 true"},
		"answer":     {api.Event{Kind: "ips", Action: p(api.EventActionBlock), Signature: p("Bad"), SignatureId: p("7"), Source: p(bad), Destination: p(tv)}, "ips true Bad 192.168.1.20 198.51.100.9 false"},
		"list":       {api.Event{Kind: "threat", List: p("drop"), Source: p(bad), Destination: p("203.0.113.1")}, "reputation true Address on the list drop  198.51.100.9 false"},
		"limit":      {api.Event{Kind: "policy", Limit: p(api.EventLimitScan), Action: p(api.EventActionDeny), Source: p(bad), Destination: p(tv)}, "flood true Port scan 192.168.1.20 198.51.100.9 false"},
		"website":    {api.Event{Kind: "policy", WebFilter: p("kids"), Category: p("Malware"), Action: p(api.EventActionReject), ServerName: p("x.example"), Source: p(tv), Destination: p(bad)}, "web-filter true x.example 192.168.1.20 198.51.100.9 true"},
		"gambling":   {api.Event{Kind: "policy", WebFilter: p("kids"), Category: p("Gambling"), Action: p(api.EventActionReject), Source: p(tv)}, ""},
		"policy":     {api.Event{Kind: "policy", Action: p(api.EventActionDeny), Source: p(tv)}, ""},
		"blocked":    {api.Event{Kind: "system", Event: p("sender-blocked"), Name: p("2001:db8::/64"), Text: p("gone")}, "blocklist true gone  2001:db8:: false"},
		"quarantine": {api.Event{Kind: "system", Event: p("quarantine"), Name: p("x"), Text: p("192.168.1.20 is in quarantine")}, "quarantine true 192.168.1.20 is in quarantine 192.168.1.20  true"},
		"honeypot":   {api.Event{Kind: "system", Event: p("attack"), Name: p(tv), Text: p("192.168.1.20: Connected to the decoy 10.0.0.9, port 22 (ssh)")}, "honeypot false 192.168.1.20: Connected to the decoy 10.0.0.9, port 22 (ssh) 192.168.1.20  true"},
		"attack":     {api.Event{Kind: "system", Event: p("attack"), Name: p(tv), Text: p("something else")}, ""},
		"link":       {api.Event{Kind: "system", Event: p("link-down")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := reader().Read(x.e)
			if !ok {
				if x.want != "" {
					t.Error("not a threat")
				}
				return
			}
			b := func(v bool) string {
				if v {
					return " true"
				}
				return " false"
			}
			if s := string(got.Source) + b(got.Blocked) + " " + got.Title + " " + model.Str(got.Device) + " " + model.Str(got.Remote) + b(model.Bool(got.Outward)); s != x.want {
				t.Errorf("got  %q\nwant %q", s, x.want)
			}
		})
	}
	if got, _ := reader().Read(api.Event{Kind: "ips", SignatureId: p("7"), Category: p("A Trojan"), Source: p(tv), Destination: p(bad)}); *got.Category != "malware" || *got.DeviceName != "tv" || *got.Country != "NL" {
		t.Errorf("%+v", got)
	}
}

func TestFilterAndSummary(t *testing.T) {
	r := reader()
	dns, ok := r.Question(api.DnsQuestion{Time: now, Device: "192.168.1.20", Name: "bad.example", Result: api.DnsResultBlocked, Category: p("phishing")})
	if !ok || dns.Title != "bad.example" || *dns.DeviceName != "tv" {
		t.Fatalf("%+v", dns)
	}
	if _, ok := r.Question(api.DnsQuestion{Result: api.DnsResultBlocked, Category: p("gambling")}); ok {
		t.Error("gambling is no threat")
	}
	for f, want := range map[Filter]bool{
		{}: true, {Device: "TV"}: true, {Device: "192.168.1.20"}: true, {Device: "02:00:00:00:00:20"}: true, {Device: "192.168.1.2"}: false,
		{Source: api.ThreatOriginDns}: true, {Source: api.ThreatOriginIps}: false, {Search: "phishing BAD blocked"}: true, {Search: "bad nothere"}: false,
		{Since: now}: true, {Since: now.Add(1)}: false, {Until: now}: false,
	} {
		if r.Fits(f, dns) != want {
			t.Errorf("%+v", f)
		}
	}
	seen := dns
	seen.Time, seen.Blocked = now.Add(-90*time.Minute), false
	old := dns
	old.Time = now.Add(-10 * time.Hour)
	s := Summary([]api.ThreatEvent{dns, seen, old}, now.Add(-2*time.Hour), now)
	if s.Total != 2 || s.Blocked != 1 || len(s.Hours) != 3 || s.Hours[0].Total != 0 || s.Hours[1].Total != 1 || s.Hours[2].Blocked != 1 || s.Devices[0].Total != 2 || *s.Devices[0].Label != "tv" {
		t.Errorf("%+v", s)
	}
}
