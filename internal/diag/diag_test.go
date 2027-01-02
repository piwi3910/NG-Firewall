package diag

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const table = `ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.10 dst=203.0.113.1 sport=50000 dport=443 packets=10 bytes=1000 src=203.0.113.1 dst=198.51.100.2 sport=443 dport=50000 packets=20 bytes=90000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 src=192.168.1.11 dst=203.0.113.1 sport=50001 dport=443 packets=5 bytes=500 src=203.0.113.1 dst=198.51.100.2 sport=443 dport=50001 packets=5 bytes=600 [OFFLOAD] mark=0 use=2
ipv4     2 icmp     1 29 src=192.168.1.10 dst=203.0.113.1 type=8 code=0 id=5 packets=1 bytes=84 [UNREPLIED] src=203.0.113.1 dst=192.168.1.10 type=0 code=0 id=5 packets=0 bytes=0 mark=0 use=1
ipv6     10 udp      17 20 src=2001:db8:2::10 dst=2001:db8:1::1 sport=1000 dport=53 packets=1 bytes=70 src=2001:db8:1::1 dst=2001:db8:2::10 sport=53 dport=1000 packets=1 bytes=100 mark=0 use=1
ipv4     2 tcp      6 100 ESTABLISHED src=192.168.1.11 dst=203.0.113.1 sport=50001 dport=443 zone=1 packets=5 bytes=500 src=203.0.113.1 dst=192.168.1.11 sport=443 dport=50001 zone=1 packets=5 bytes=600 [ASSURED] mark=0 use=2
garbage
`

func TestConnections(t *testing.T) {
	get := func(q Filter) api.ConnectionList {
		var fs []flow
		if err := parseFlows(strings.NewReader(table), func(f flow) {
			if q.match(f) {
				fs = append(fs, f)
			}
		}); err != nil {
			t.Fatal(err)
		}
		return list(fs, Filter{Limit: 2})
	}
	find := func(text, sort string) (out []string) {
		var fs []flow
		_ = parseFlows(strings.NewReader(table), func(f flow) { fs = append(fs, f) })
		names := func(a string) (string, string) {
			if a == "192.168.1.11" {
				return "tv", "02:00:00:00:00:11"
			}
			return "", ""
		}
		for _, c := range list(fs, Filter{Limit: 9, Search: text, Sort: sort, NameOf: names}).Connections {
			out = append(out, c.Protocol+" "+c.Source)
		}
		return out
	}
	for q, want := range map[[2]string]string{
		{"", "source"}:                       "tcp 192.168.1.10,icmp 192.168.1.10,tcp 192.168.1.11,udp 2001:db8:2::10",
		{"device:tv", ""}:                    "tcp 192.168.1.11",
		{"received:>10k", ""}:                "tcp 192.168.1.10",
		{"protocol:icmp or port:53", "port"}: "udp 2001:db8:2::10,icmp 192.168.1.10",
		{"not protocol:tcp,udp", ""}:         "icmp 192.168.1.10",
		{"", "sent"}:                         "udp 2001:db8:2::10,icmp 192.168.1.10,tcp 192.168.1.11,tcp 192.168.1.10",
	} {
		got := strings.Join(find(q[0], q[1]), ",")
		if got != want {
			t.Errorf("%q: %s", q, got)
		}
	}
	if top := *list(nil, Filter{Values: 1}).Top; len(top) != len(counted) {
		t.Errorf("%+v", top)
	}

	l := get(Filter{})
	if l.Total != 4 || len(l.Connections) != 2 {
		t.Fatalf("%+v", l)
	}
	self := netip.MustParseAddr("198.18.0.1")
	own := []flow{{proto: "tcp", src: self, dst: netip.MustParseAddr("10.43.0.1"), rsrc: self, rdst: self},
		{proto: "tcp", src: netip.MustParseAddr("127.0.0.1"), dst: self, rsrc: self, rdst: netip.MustParseAddr("127.0.0.1")},
		{proto: "tcp", src: netip.MustParseAddr("192.168.1.10"), dst: self, rsrc: self, rdst: netip.MustParseAddr("192.168.1.10")}}
	for hide, want := range map[bool]int{true: 1, false: 3} {
		if l := list(own, Filter{Limit: 9, Own: map[netip.Addr]bool{self: true}, HideOwn: hide}); l.Total != want || *l.Own != 2 || l.Connections[want-1].Own != nil {
			t.Errorf("own hidden %v: %+v", hide, l)
		}
	}
	c := l.Connections[0]
	if *c.State != "ESTABLISHED" || c.ReceivedBytes != 90000 || c.FastPath || *c.TranslatedSource != "198.51.100.2" || c.TranslatedDestination != nil || *c.DestinationPort != 443 {
		t.Errorf("%+v", c)
	}
	if c := l.Connections[1]; !c.FastPath || c.State != nil {
		t.Errorf("%+v", c)
	}
	for want, q := range map[int]Filter{3: {Network: netip.MustParsePrefix("203.0.113.0/24")}, 2: {Port: 443}, 1: {Protocol: "icmp"}, 0: {Port: 443, Protocol: "udp"}} {
		if got := get(q).Total; got != want {
			t.Errorf("%+v matches %d, want %d", q, got, want)
		}
	}
}

func TestDevices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, fail := int64(0), false
		d := &Devices{flows: func(_ context.Context, each func(flow)) error {
			if fail {
				return errors.New("no")
			}
			n++
			a := netip.MustParseAddr
			each(flow{src: a("192.168.1.10"), rdst: a("192.168.1.10"), dst: a("203.0.113.1"), rsrc: a("203.0.113.1"), sent: n * 250000, received: n * 2500000})
			each(flow{src: a("192.168.1.1"), rdst: a("192.168.1.1"), dst: a("192.168.1.20"), rsrc: a("192.168.1.20")})
			each(flow{src: a("192.168.1.1"), rdst: a("192.168.1.1"), dst: a("192.168.1.255"), rsrc: a("192.168.1.255")}) // to everybody
			return nil
		}}
		in := []Inside{{"lan0", netip.MustParsePrefix("192.168.1.0/24"), netip.MustParseAddr("192.168.1.1")}}
		if got := d.Read(in); len(got) != 2 || got[0].ReceiveBitsPerSecond != 0 {
			t.Errorf("at first: %+v", got)
		}
		time.Sleep(5 * time.Second)
		got := d.Read(in)
		if len(got) != 2 || got[0].Address != "192.168.1.10" || got[0].ReceiveBitsPerSecond != 10e6 || got[0].SendBitsPerSecond != 1e6 || got[0].Interface != "lan0" {
			t.Errorf("later: %+v", got)
		}
		time.Sleep(time.Minute)
		at := n
		time.Sleep(time.Minute)
		if n != at {
			t.Error("still measuring while nobody looks")
		}
		if len(d.Read(in)) != 2 {
			t.Error("does not start again")
		}
		time.Sleep(time.Minute)
	})
}

func TestPolicy(t *testing.T) {
	c := model.Config{
		Zones:    []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https", "ping"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Services: []api.Service{{Name: "http", Protocol: "tcp", Ports: &[]string{"80", "8000-8100"}}, {Name: "web", Protocol: "group", Members: &[]string{"http"}}},
		Policies: []api.Policy{
			{Name: "off", From: "inside", To: "outside", Action: "reject", Disabled: model.Ptr(true)},
			{Name: "block", From: "inside", To: "outside", Action: "reject", Destinations: &[]string{"bad"}},
			{Name: "web", From: "inside", To: "outside", Action: "allow", Services: &[]string{"web"}},
			{Name: "blockssh", From: "outside", To: "firewall", Action: "reject", Services: &[]string{"http"}},
			{Name: "publish", From: "outside", To: "inside", Action: "allow", Destinations: &[]string{"server"}},
		},
		SourceNat:      []api.SourceNat{{Name: "nat", To: "outside"}},
		DestinationNat: []api.DestinationNat{{Name: "fwd", From: "outside", Protocol: "tcp", Port: "9000", Target: "192.168.1.10", TargetPort: model.Ptr("80")}},
	}
	one := func(s string) []ipset.Range { r, _ := ipset.Parse(s); return []ipset.Range{r} }
	contents := objects.Contents{"bad": one("198.51.100.0/24"), "server": one("192.168.1.10")}
	route := func(a netip.Addr, _ string) (Hop, error) {
		switch {
		case a.String() == "192.168.1.1" || a.String() == "203.0.113.2":
			return Hop{Interface: "lo", Local: true}, nil
		case strings.HasPrefix(a.String(), "192.168.1."):
			return Hop{Interface: "lan0"}, nil
		case strings.HasPrefix(a.String(), "10."):
			return Hop{Interface: "vpn0"}, nil
		}
		return Hop{Interface: "wan0"}, nil
	}
	for _, x := range []struct {
		from, to, proto string
		port            int
		action, policy  string
	}{
		{"192.168.1.5", "203.0.113.1", "tcp", 80, "allow", "web"},
		{"192.168.1.5", "203.0.113.1", "tcp", 8050, "allow", "web"},
		{"192.168.1.5", "203.0.113.1", "tcp", 443, "deny", ""},
		{"192.168.1.5", "203.0.113.1", "udp", 80, "deny", ""},
		{"192.168.1.5", "198.51.100.7", "tcp", 80, "reject", "block"},
		{"192.168.1.5", "192.168.1.1", "tcp", 443, "allow", ""},
		{"192.168.1.5", "192.168.1.1", "tcp", 22, "deny", ""},
		{"192.168.1.5", "192.168.1.1", "icmp", 0, "allow", ""},
		{"203.0.113.9", "203.0.113.2", "tcp", 9000, "allow", "publish"},
		{"203.0.113.9", "203.0.113.2", "tcp", 9001, "deny", ""},
		{"203.0.113.9", "203.0.113.2", "tcp", 80, "reject", "blockssh"},
		{"203.0.113.9", "192.168.1.11", "tcp", 80, "deny", ""},
		{"10.0.0.1", "192.168.1.11", "tcp", 80, "deny", ""},
		{"192.168.1.5", "10.0.0.1", "tcp", 80, "deny", ""},
	} {
		r, err := Policy(c, contents, System{Route: route}, Question{Source: netip.MustParseAddr(x.from), Destination: netip.MustParseAddr(x.to), Protocol: x.proto, Port: x.port})
		if err != nil || r.Action != x.action || model.Str(r.Policy) != x.policy || r.Reason == "" {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
	}
}

func TestPolicyOfAKnownUser(t *testing.T) {
	c := model.Config{
		Zones:    []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "servers", Interfaces: []string{"srv0"}}},
		Groups:   []api.Group{{Name: "admins", Members: &[]string{"ann"}}},
		Policies: []api.Policy{{Name: "ssh", From: "inside", To: "servers", Action: "allow", Users: &[]string{"admins"}}},
	}
	route := func(a netip.Addr, _ string) (Hop, error) {
		return Hop{Interface: map[bool]string{true: "lan0", false: "srv0"}[strings.HasPrefix(a.String(), "192.168.1.")]}, nil
	}
	for _, x := range []struct {
		user   string
		groups []string
		want   string
	}{{"", nil, "deny"}, {"ann", nil, "allow"}, {"bob", nil, "deny"}, {"bob", []string{"admins"}, "allow"}} {
		r, err := Policy(c, nil, System{Route: route}, Question{Source: netip.MustParseAddr("192.168.1.5"), Destination: netip.MustParseAddr("10.0.0.1"), Protocol: "tcp", Port: 22, App: "ssh", User: x.user, Groups: x.groups})
		if err != nil || r.Action != x.want {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
	}
}

func TestPolicyWithPublishedServices(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Addresses: &[]string{"192.168.1.1/24"}}, {Name: "wan0"}},
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		PublishedServices: &[]api.PublishedService{
			{Name: "shop", From: []string{"outside", "inside"}, Mode: "https", Port: 443},
			{Name: "office", From: []string{"outside"}, Mode: "tcp", Port: 25, Sources: &[]string{"partner"}},
		},
	}
	r, _ := ipset.Parse("198.51.100.0/24")
	route := func(a netip.Addr, _ string) (Hop, error) {
		local := a.String() == "192.168.1.1" || a.String() == "203.0.113.2"
		return Hop{Interface: map[bool]string{true: "lan0", false: "wan0"}[strings.HasPrefix(a.String(), "192.168.1.")], Local: local}, nil
	}
	for _, x := range []struct {
		from, to string
		port     int
		action   string
		says     string
	}{
		{"203.0.113.9", "203.0.113.2", 443, "allow", "olicy shop"},
		{"192.168.1.5", "203.0.113.2", 443, "allow", "olicy shop"},
		{"192.168.1.5", "192.168.1.1", 443, "allow", "olicy shop"},
		{"192.168.1.5", "192.168.1.1", 4443, "allow", "may use https"},
		{"198.51.100.4", "203.0.113.2", 25, "allow", "olicy office"},
		{"203.0.113.9", "203.0.113.2", 25, "deny", ""},
		{"192.168.1.5", "203.0.113.2", 25, "deny", ""},
	} {
		got, err := Policy(c, objects.Contents{"partner": {r}}, System{Route: route}, Question{Source: netip.MustParseAddr(x.from), Destination: netip.MustParseAddr(x.to), Protocol: "tcp", Port: x.port})
		if err != nil || got.Action != x.action || !strings.Contains(got.Reason, x.says) {
			t.Errorf("%+v: %+v %v", x, got, err)
		}
	}
}

// Without anything published, port 443 leads to the web interface for those who may use it.
func TestPolicyWithRedirectToWeb(t *testing.T) {
	c := model.Effective(model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Addresses: &[]string{"192.168.1.1/24"}}, {Name: "wan0"}},
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
	})
	sys := System{Route: func(a netip.Addr, _ string) (Hop, error) {
		lan := strings.HasPrefix(a.String(), "192.168.1.")
		return Hop{Interface: map[bool]string{true: "lan0", false: "wan0"}[lan], Local: a.String() == "192.168.1.1"}, nil
	}}
	for from, want := range map[string]string{"192.168.1.5": "allow", "203.0.113.9": "deny"} {
		got, err := Policy(c, objects.Contents{}, sys, Question{Source: netip.MustParseAddr(from), Destination: netip.MustParseAddr("192.168.1.1"), Protocol: "tcp", Port: 443})
		if err != nil || got.Action != want || strings.Contains(strings.Join(got.Steps, " "), "on port 4443") != (want == "allow") {
			t.Errorf("%s: %+v %v", from, got, err)
		}
	}
}

func TestPolicyWithIPv6(t *testing.T) {
	c := model.Config{
		Zones: []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Policies: []api.Policy{
			{Name: "block", From: "inside", To: "outside", Action: "reject", Destinations: &[]string{"bad"}},
			{Name: "all", From: "inside", To: "outside", Action: "allow"},
			{Name: "publish", From: "outside", To: "inside", Action: "allow", Destinations: &[]string{"server"}},
		},
		SourceNat:      []api.SourceNat{{Name: "backup", To: "outside", Ipv6: model.Ptr(true)}},
		DestinationNat: []api.DestinationNat{{Name: "fwd", From: "outside", Protocol: "tcp", Port: "9000", Target: "2001:db8:2::10"}},
		Nat64:          &api.Nat64{Enabled: model.Ptr(true), Zone: model.Ptr("outside")},
	}
	one := func(s string) []ipset.Range { r, _ := ipset.Parse(s); return []ipset.Range{r} }
	contents := objects.Contents{"bad": one("198.51.100.0/24"), "server": one("2001:db8:2::10")}
	route := func(a netip.Addr, _ string) (Hop, error) {
		switch s := a.String(); {
		case s == "2001:db8:1::2":
			return Hop{Interface: "lo", Local: true}, nil
		case strings.HasPrefix(s, "2001:db8:2:"):
			return Hop{Interface: "lan0"}, nil
		case strings.HasPrefix(s, "64:ff9b:"):
			return Hop{Interface: model.Nat64Interface}, nil
		}
		return Hop{Interface: "wan0"}, nil
	}
	for _, x := range []struct{ from, to, action, policy, step string }{
		{"2001:db8:2::5", "2001:db8:9::1", "allow", "all", "Policy backup"},
		{"2001:db8:2::5", "64:ff9b::203.0.113.1", "allow", "all", "translated"},
		{"2001:db8:2::5", "64:ff9b::198.51.100.7", "reject", "block", "translated"},
		{"2001:db8:9::1", "2001:db8:1::2", "allow", "publish", "fwd"},
	} {
		r, err := Policy(c, contents, System{Route: route}, Question{Source: netip.MustParseAddr(x.from), Destination: netip.MustParseAddr(x.to), Protocol: "tcp", Port: 9000})
		if err != nil || r.Action != x.action || model.Str(r.Policy) != x.policy || !strings.Contains(strings.Join(r.Steps, "\n"), x.step) {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
	}
}

func TestPolicyWithInspection(t *testing.T) {
	c := model.Config{
		Ips:      &api.Ips{Enabled: model.Ptr(true)},
		Zones:    []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Policies: []api.Policy{{Name: "web", From: "inside", To: "outside", Action: "allow", Ips: model.Ptr(api.IpsModeBlock)}},
	}
	route := func(a netip.Addr, _ string) (Hop, error) {
		if a.String() == "192.168.1.5" {
			return Hop{Interface: "lan0"}, nil
		}
		return Hop{Interface: "wan0"}, nil
	}
	r, err := Policy(c, nil, System{Route: route}, Question{Source: netip.MustParseAddr("192.168.1.5"), Destination: netip.MustParseAddr("203.0.113.1"), Protocol: "tcp", Port: 80})
	if err != nil || r.Action != "allow" || !strings.Contains(strings.Join(r.Steps, "\n"), "stops attacks") {
		t.Errorf("%+v %v", r, err)
	}
}

func TestPolicyWithUsers(t *testing.T) {
	c := model.Config{
		Zones:   []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Users:   []api.User{{Name: "kid"}, {Name: "gone", Disabled: model.Ptr(true)}},
		Groups:  []api.Group{{Name: "children", Members: &[]string{"kid", "gone"}}},
		Devices: []api.Device{{Name: "tablet", User: model.Ptr("kid"), Macs: &[]string{"02-00-00-00-00-0A"}}, {Name: "old", User: model.Ptr("gone"), Macs: &[]string{"02:00:00:00:00:0b"}}},
		Policies: []api.Policy{
			{Name: "bedtime", From: "inside", To: "outside", Users: &[]string{"children"}, Action: "reject"},
			{Name: "rest", From: "inside", To: "outside", Action: "allow"},
		},
	}
	signedIn, _ := ipset.Parse("192.168.1.8")
	contents := objects.Contents{render.PolicyUsers("bedtime"): {signedIn}}
	route := func(a netip.Addr, _ string) (Hop, error) {
		if strings.HasPrefix(a.String(), "192.168.1.") {
			return Hop{Interface: "lan0"}, nil
		}
		return Hop{Interface: "wan0"}, nil
	}
	for _, x := range []struct{ from, mac, policy string }{
		{"192.168.1.5", "", "rest"},
		{"192.168.1.5", "02:00:00:00:00:0c", "rest"},
		{"192.168.1.5", "02:00:00:00:00:0b", "rest"}, // the user is disabled
		{"192.168.1.5", "02:00:00:00:00:0a", "bedtime"},
		{"192.168.1.8", "", "bedtime"},
	} {
		r, err := Policy(c, contents, System{Route: route}, Question{Source: netip.MustParseAddr(x.from), Hardware: x.mac, Destination: netip.MustParseAddr("203.0.113.1"), Protocol: "tcp", Port: 80})
		if err != nil || model.Str(r.Policy) != x.policy {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
		if x.policy == "rest" && !strings.Contains(strings.Join(r.Steps, "\n"), "not known as children") {
			t.Errorf("the steps do not say why: %v", r.Steps)
		}
	}
}

func TestCaptureNeverRecordsItself(t *testing.T) {
	a := strings.Join(Capture{Interface: "lan0", Network: netip.MustParsePrefix("10.0.0.0/8"), Port: 53, Protocol: "udp", Packets: 5, Web: 4443,
		Client: netip.MustParseAddr("192.168.1.5"), Local: netip.MustParseAddr("192.168.1.1")}.args(), " ")
	if !strings.HasSuffix(a, "net 10.0.0.0/8 and port 53 and udp and not (tcp port 4443 and host 192.168.1.5 and host 192.168.1.1)") {
		t.Error(a)
	}
}

func TestPolicyWithApps(t *testing.T) {
	c := model.Config{
		Zones: []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Policies: []api.Policy{
			{Name: "no-video", From: "inside", To: "outside", Action: "deny", Apps: &[]string{"video"}},
			{Name: "rest", From: "inside", To: "outside", Action: "allow"},
		},
	}
	route := func(a netip.Addr, _ string) (Hop, error) {
		if a.String() == "192.168.1.5" {
			return Hop{Interface: "lan0"}, nil
		}
		return Hop{Interface: "wan0"}, nil
	}
	q := Question{Source: netip.MustParseAddr("192.168.1.5"), Destination: netip.MustParseAddr("203.0.113.1"), Protocol: "tcp", Port: 443}
	for app, want := range map[string]string{"": "rest", "netflix": "no-video", "ssh": "rest"} {
		q.App = app
		r, err := Policy(c, nil, System{Route: route}, q)
		if err != nil || model.Str(r.Policy) != want {
			t.Errorf("%q: %+v %v", app, r, err)
		}
	}
	q.App = "nonsense"
	if _, err := Policy(c, nil, System{Route: route}, q); err == nil {
		t.Error("an unknown app was accepted")
	}
}

func TestPolicyWithTagsAndPolicyRoutes(t *testing.T) {
	c := model.Config{
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}, {Name: "second", Interfaces: []string{"wan1"}}, {Name: "red", Interfaces: []string{"red0"}}},
		Vrfs:       &[]api.Vrf{{Name: "vr", Interfaces: []string{"red0"}}},
		Interfaces: []api.Interface{{Name: "wan1", Addresses: &[]string{"198.18.0.2/24"}}},
		Tags:       &[]api.Tag{{Name: "voice", Number: 1}, {Name: "bulk", Number: 2}},
		Devices:    []api.Device{{Name: "phone", Macs: &[]string{"02:00:00:00:00:01"}}},
		Addresses:  []api.Address{{Name: "phones", Type: "device", Devices: &[]string{"phone"}}, {Name: "nobody", Type: "dynamic"}},
		Tagging: &[]api.TagRule{
			{Name: "none", Sources: &[]string{"nobody"}, Tag: "bulk"},
			{Name: "calls", Dscp: &[]api.Dscp{"ef"}, Tag: "voice"},
			{Name: "phones", Sources: &[]string{"phones"}, Tag: "voice"},
		},
		PolicyRoutes: &[]api.PolicyRoute{{Name: "calls", From: "inside", Tags: &[]string{"voice"}, Gateway: model.Ptr("198.18.0.1"), Strict: model.Ptr(true)}},
		Policies: []api.Policy{
			{Name: "voice", From: "inside", To: "second", Action: "allow", Tags: &[]string{"voice"}},
			{Name: "wrong", From: "inside", To: "outside", Action: "reject", Tags: &[]string{"voice"}},
			{Name: "rest", From: "inside", To: "outside", Action: "allow", SetTag: model.Ptr("bulk")},
		},
		SourceNat: []api.SourceNat{{Name: "v", To: "outside", Tags: &[]string{"voice"}, Address: model.Ptr("203.0.113.8")}, {Name: "b", To: "outside", Tags: &[]string{"bulk"}, Address: model.Ptr("203.0.113.9")}},
	}
	up := true
	sys := System{Up: func(string) bool { return up }, Route: func(a netip.Addr, vrf string) (Hop, error) {
		switch {
		case vrf == "vr" || a.String() == "10.9.0.1":
			return Hop{Interface: "red0", Default: vrf == ""}, nil
		case strings.HasPrefix(a.String(), "192.168.1."):
			return Hop{Interface: "lan0"}, nil
		}
		return Hop{Interface: "wan0", Default: true}, nil
	}}
	for _, x := range []struct {
		mac, dscp           string
		up                  bool
		action, to, tag, in string
	}{
		{"", "", true, "allow", "outside", "bulk", "Policy b "},
		{"", "ef", true, "allow", "second", "voice", "Policy calls sends it out on wan1 to 198.18.0.1"},
		{"02:00:00:00:00:01", "", true, "allow", "second", "voice", "Tagging rule phones"},
		{"", "ef", false, "deny", "", "voice", "allows no other way"},
	} {
		up = x.up
		r, err := Policy(c, nil, sys, Question{Source: netip.MustParseAddr("192.168.1.5"), Destination: netip.MustParseAddr("203.0.113.1"), Protocol: "tcp", Port: 80, Hardware: x.mac, Dscp: x.dscp})
		if err != nil || r.Action != x.action || model.Str(r.To) != x.to || model.Str(r.Tag) != x.tag || !strings.Contains(strings.Join(r.Steps, "\n"), x.in) {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
	}
	r, err := Policy(c, nil, sys, Question{Source: netip.MustParseAddr("10.9.0.1"), Destination: netip.MustParseAddr("10.9.1.1"), Protocol: "tcp", Port: 80})
	if err != nil || model.Str(r.From) != "red" || model.Str(r.To) != "red" {
		t.Errorf("in a VRF: %+v %v", r, err)
	}
}

func TestPolicyWithSteeringRules(t *testing.T) {
	names := func(s ...string) *[]string { return &s }
	c := model.Effective(model.Config{
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0", "wan1"}}},
		Interfaces: []api.Interface{{Name: "wan0"}, {Name: "wan1"}, {Name: "lan0"}},
		Tags:       &[]api.Tag{{Name: "voice", Number: 1}},
		Tagging:    &[]api.TagRule{{Name: "calls", Dscp: &[]api.Dscp{"ef"}, Tag: "voice"}},
		Services:   []api.Service{{Name: "mail", Protocol: "tcp", Ports: names("25")}},
		Bandwidths: &[]api.Bandwidth{{Name: "slow", Priority: model.Ptr(api.BandwidthPriorityLow)}},
		Sdwan: &api.Sdwan{Lines: &[]api.SdwanLine{{Name: "fiber", Interface: "wan0"}, {Name: "lte", Interface: "wan1"}},
			Steering: &[]api.SdwanSteering{{Name: "phones", Tags: names("voice"), Lines: names("lte")}, {Name: "copies", Bandwidths: names("slow"), Lines: names("lte")}}},
		Policies: []api.Policy{
			{Name: "all", From: "inside", To: "outside", Action: "allow", Services: names("http")},
			{Name: "mail", From: "inside", To: "outside", Action: "allow", Services: names("mail"), Bandwidth: model.Ptr("slow")},
			{Name: "in", From: "outside", To: "inside", Action: "allow", Bandwidth: model.Ptr("slow")},
		},
	})
	lte := render.Choice{Internet4: []render.Way{{Line: "lte", Weight: 1}}}
	sys := System{Steering: render.Steering{Routes: map[string]render.Choice{"sdwan/phones": lte, "mail/sdwan/copies": lte, "in/sdwan/copies": lte}}, Route: func(a netip.Addr, _ string) (Hop, error) {
		if strings.HasPrefix(a.String(), "192.168.1.") {
			return Hop{Interface: "lan0"}, nil
		}
		return Hop{Interface: "wan0", Default: true}, nil
	}}
	for _, x := range []struct {
		from, to, dscp string
		port           int
		want, not      string
	}{
		{"192.168.1.5", "203.0.113.1", "", 25, "Steering rule copies, for the bandwidth of policy mail, sends it over lte", "phones"},
		{"192.168.1.5", "203.0.113.1", "ef", 80, "Steering rule phones sends it over lte", "copies"},
		{"192.168.1.5", "203.0.113.1", "", 80, "Policy all leaves it to the routing table", "sends it over"},
		{"203.0.113.1", "192.168.1.5", "", 80, "Policy in matches", "sends it over"},
	} {
		r, err := Policy(c, nil, sys, Question{Source: netip.MustParseAddr(x.from), Destination: netip.MustParseAddr(x.to), Protocol: "tcp", Port: x.port, Dscp: x.dscp})
		if steps := strings.Join(r.Steps, "\n"); err != nil || r.Action != "allow" || !strings.Contains(steps, x.want) || strings.Contains(steps, x.not) {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
	}
}

func TestPolicyWithNatConditions(t *testing.T) {
	c := model.Config{
		Zones:     []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Addresses: []api.Address{{Name: "office", Type: "static"}},
		Services:  []api.Service{{Name: "mail", Protocol: "tcp", Ports: &[]string{"25", "587"}}},
		Policies:  []api.Policy{{Name: "out", From: "inside", To: "outside", Action: "allow"}, {Name: "in", From: "outside", To: "inside", Action: "allow"}},
		SourceNat: []api.SourceNat{
			{Name: "keep", To: "outside", Destinations: &[]string{"office"}, Keep: model.Ptr(true)},
			{Name: "mail", To: "outside", Services: &[]string{"mail"}, Address: model.Ptr("203.0.113.9")},
			{Name: "rest", To: "outside"},
		},
		DestinationNat: []api.DestinationNat{{Name: "fwd", From: "outside", Protocol: "tcp", Port: "mail", Target: "192.168.1.9", Sources: &[]string{"office"}}},
	}
	one, _ := ipset.Parse("198.51.100.0/24")
	sys := System{Route: func(a netip.Addr, _ string) (Hop, error) {
		switch {
		case a.String() == "203.0.113.2":
			return Hop{Interface: "lo", Local: true}, nil
		case strings.HasPrefix(a.String(), "192.168.1."):
			return Hop{Interface: "lan0"}, nil
		}
		return Hop{Interface: "wan0", Default: true}, nil
	}}
	for _, x := range []struct {
		from, to string
		port     int
		want     string
	}{
		{"192.168.1.5", "198.51.100.1", 25, "keep leaves"}, {"192.168.1.5", "192.0.2.1", 25, "mail changes the sender to 203.0.113.9"}, {"192.168.1.5", "192.0.2.1", 80, "rest changes"},
		{"198.51.100.4", "203.0.113.2", 587, "fwd sends it to 192.168.1.9 port 587"}, {"192.0.2.4", "203.0.113.2", 587, "for the firewall itself"}, {"198.51.100.4", "203.0.113.2", 80, "for the firewall itself"},
	} {
		r, err := Policy(c, objects.Contents{"office": {one}}, sys, Question{Source: netip.MustParseAddr(x.from), Destination: netip.MustParseAddr(x.to), Protocol: "tcp", Port: x.port})
		if err != nil || !strings.Contains(strings.Join(r.Steps, "\n"), x.want) {
			t.Errorf("%+v: %+v %v", x, r, err)
		}
	}
}

func TestPolicyWithBandwidth(t *testing.T) {
	c := model.Config{
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Bandwidths: &[]api.Bandwidth{{Name: "news", DownloadMbit: model.Ptr(10)}, {Name: "rest", DownloadMbit: model.Ptr(20)}},
		Policies: []api.Policy{
			{Name: "marked", From: "inside", To: "outside", Action: "continue", Dscp: &[]api.Dscp{"cs1"}, Bandwidth: model.Ptr("news")},
			{Name: "all", From: "inside", To: "outside", Action: "allow", Bandwidth: model.Ptr("rest")},
		},
	}
	route := func(a netip.Addr, _ string) (Hop, error) {
		return Hop{Interface: map[bool]string{true: "lan0", false: "wan0"}[strings.HasPrefix(a.String(), "192.168.1.")]}, nil
	}
	for mark, want := range map[string]string{"cs1": "news", "ef": "rest", "": "rest"} {
		got, err := Policy(c, nil, System{Route: route}, Question{Source: netip.MustParseAddr("192.168.1.5"), Destination: netip.MustParseAddr("203.0.113.1"), Protocol: "tcp", Port: 80, Dscp: mark})
		if err != nil || got.Action != "allow" || model.Str(got.Bandwidth) != want {
			t.Errorf("%q: %+v %v", mark, got, err)
		}
	}
}

func TestCutLooksAgain(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("203.0.113.1")
	one := flow{proto: "tcp", src: a, dst: b, sport: 1000, dport: 80}
	two := flow{proto: "tcp", src: a, dst: b, sport: 1001, dport: 80, fast: true}
	allowed := flow{proto: "tcp", src: a, dst: b, sport: 1002, dport: 80}
	// The first list lacks one, and the first attempt at the other fails.
	lists := [][]flow{{one}, {one, two, allowed}, {allowed}}
	tries := 0
	found, err := cutUntil(t.Context(), func(flow) bool { return true }, func(_ context.Context, each func(flow)) error {
		for _, f := range lists[0] {
			each(f)
		}
		lists = lists[1:]
		return nil
	}, func(f flow) error {
		if tries++; tries == 1 {
			return errors.New("busy")
		}
		if f.sport == allowed.sport {
			t.Error("a new connection was ended")
		}
		return nil
	})
	if err != nil || len(found) != 2 || tries != 3 || len(lists) != 0 {
		t.Errorf("%d found, %d tries, %v", len(found), tries, err)
	}
}
