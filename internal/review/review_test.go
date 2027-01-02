package review

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func l(s ...string) *[]string { return &s }

const (
	allow = api.PolicyActionAllow
	deny  = api.PolicyActionDeny
)

func first() model.Config {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	model.Normalize(&c)
	return c
}

func ids(r Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Id)
	}
	return out
}

func find(t *testing.T, r Report, id string) Finding {
	t.Helper()
	i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Id == id })
	if i < 0 {
		t.Fatalf("no %s in %v", id, ids(r))
	}
	return r.Findings[i]
}

// fixed applies a finding and says whether it is gone, without a new problem.
func fixed(t *testing.T, c model.Config, id string) model.Config {
	t.Helper()
	f := find(t, Look(c, Facts{}), id)
	if f.Fix == nil {
		t.Fatalf("%s has no fix", id)
	}
	next := model.Clone(c)
	f.Fix(&next)
	if p := model.Validate(next); len(p) > 0 {
		t.Errorf("%s makes problems: %v", id, p)
	}
	if slices.Contains(ids(Look(next, Facts{})), id) {
		t.Errorf("%s is still there after its fix", id)
	}
	return next
}

func TestFirstConfig(t *testing.T) {
	c := first()
	r := Look(c, Facts{})
	for _, f := range r.Findings {
		if f.Importance == high || f.Kind == api.SecurityFindingKindPolicy {
			t.Errorf("a new firewall should not have %s", f.Id)
		}
	}
	if r.Score < 60 || r.Score == 100 {
		t.Errorf("score %d", r.Score)
	}
	// With one port it is a device in the network of another router.
	one := engine.FirstConfig([]string{"eth0"})
	if z := model.InternetZones(one); len(z) > 0 {
		t.Errorf("%v is not the internet", z)
	}
}

func TestInternetZones(t *testing.T) {
	c := first()
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "eth2", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: l("198.51.100.2/30")},
		api.Interface{Name: "wan0", Type: api.InterfaceTypePppoe, Mode: api.InterfaceModeNone},
		api.Interface{Name: "eth3", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: l("10.9.0.2/24")})
	c.Zones = append(c.Zones, api.Zone{Name: "office", Interfaces: []string{"eth2"}}, api.Zone{Name: "home", Interfaces: []string{"wan0"}}, api.Zone{Name: "router", Interfaces: []string{"eth3"}})
	c.Routes = []api.Route{{Destination: "0.0.0.0/0", Gateway: "10.9.0.1"}}
	if z := model.InternetZones(c); !slices.Equal(z, []string{"outside", "office", "home", "router"}) {
		t.Error(z)
	}
}

func TestManagementFromInternet(t *testing.T) {
	c := first()
	c.Zones[0].Access = &[]api.ZoneAccess{api.ZoneAccessPing, api.ZoneAccessHttps, api.ZoneAccessDns}
	c.Users[0].Password = model.Ptr("$2a$10$abcdefghijklmnopqrstuuJ5n1r8l1x1l1l1l1l1l1l1l1l1l1l1l")
	r := Look(c, Facts{})
	if r.Score > atRisk || find(t, r, "two-factor").Importance != high {
		t.Errorf("%d %v", r.Score, ids(r))
	}
	find(t, r, "no-attacker-blocking")
	c = fixed(t, c, "service-from-internet/dns-outside")
	next := fixed(t, c, "management-from-internet/outside")
	if a := *next.Zones[0].Access; !slices.Equal(a, []api.ZoneAccess{api.ZoneAccessPing}) {
		t.Error(a)
	}
	fixed(t, c, "no-attacker-blocking")
	fixed(t, c, "two-factor")

	// Only administrators, as the documentation shows.
	c.Addresses = []api.Address{{Name: "admins", Type: api.AddressTypeStatic, Values: l("198.51.100.7")}}
	c.Policies = append(c.Policies, api.Policy{Name: "manage", From: "outside", To: "firewall", Sources: l("admins"), Services: l("https"), Action: allow},
		api.Policy{Name: "no-manage", From: "outside", To: "firewall", Services: l("https"), Action: deny})
	if slices.Contains(ids(Look(c, Facts{})), "management-from-internet/outside") {
		t.Error("only administrators get in")
	}
	c.Policies = append([]api.Policy{{Name: "all", From: "outside", To: "firewall", Action: allow}}, c.Policies...)
	if f := find(t, Look(c, Facts{}), "management-from-internet/outside"); f.Fix != nil || (*f.Path)[1] != "all" {
		t.Errorf("%+v", f)
	}
}

func TestAccepted(t *testing.T) {
	c := first()
	c.Zones[0].Access = &[]api.ZoneAccess{api.ZoneAccessHttps}
	before := Look(c, Facts{}).Score
	c.SecurityCheck = &api.SecurityCheck{Accepted: &[]api.AcceptedFinding{{Finding: "management-from-internet/outside", Reason: model.Ptr("Only for a test")}}}
	if p := model.Validate(c); len(p) > 0 {
		t.Error(p)
	}
	r := Look(c, Facts{})
	f := find(t, r, "management-from-internet/outside")
	if !model.Bool(f.Accepted) || *f.Reason != "Only for a test" || r.Score <= before || r.Findings[len(r.Findings)-1].Id != f.Id {
		t.Errorf("%d %d %+v", before, r.Score, f)
	}
	(*c.SecurityCheck.Accepted)[0].Finding = "what ever"
	if len(model.Validate(c)) == 0 {
		t.Error("accepted a name that no finding has")
	}
}

func TestFromInternet(t *testing.T) {
	c := first()
	c.Addresses = []api.Address{{Name: "nas", Type: api.AddressTypeStatic, Values: l("192.168.1.9")}, {Name: "office", Type: api.AddressTypeStatic, Values: l("198.51.100.7")}}
	to := func(name, port string) *api.SendTo { return &api.SendTo{Address: &name, Port: &port} }
	c.Policies = append(c.Policies,
		api.Policy{Name: "everything", From: "outside", To: "inside", Action: allow, Destinations: l("nas")},
		api.Policy{Name: "desktop", From: "outside", Action: allow, Services: l("https"), SendTo: to("nas", "3389")},
		api.Policy{Name: "from-office", From: "outside", Action: allow, Services: l("rdp"), Sources: l("office"), SendTo: to("nas", "3389")},
		api.Policy{Name: "old-files", From: "inside", To: "outside", Action: allow, Services: l("ftp"), Destinations: l("office")})
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	r := Look(c, Facts{})
	got := ids(r)
	for _, id := range []string{"open-to-internet/everything", "dangerous-port/desktop", "unencrypted/old-files", "incoming-not-inspected/from-office", "not-logged"} {
		find(t, r, id)
	}
	if slices.Contains(got, "dangerous-port/from-office") || slices.Contains(got, "open-to-internet/desktop") {
		t.Error(got)
	}
	fixed(t, c, "open-to-internet/everything")
	fixed(t, c, "not-logged")
	c.Ips = &api.Ips{Enabled: model.Ptr(true)}
	fixed(t, c, "incoming-not-inspected/desktop")
}

func TestPolicyOrder(t *testing.T) {
	c := first()
	c.Addresses = []api.Address{
		{Name: "net", Type: api.AddressTypeStatic, Values: l("10.0.0.0/8")}, {Name: "pc", Type: api.AddressTypeStatic, Values: l("10.0.0.5")},
		{Name: "pcs", Type: api.AddressTypeGroup, Members: l("pc")}, {Name: "sites", Type: api.AddressTypeDns, Values: l("example.com")},
	}
	base := api.Policy{From: "inside", To: "outside"}
	p := func(name string, action api.PolicyAction, src, services *[]string) api.Policy {
		x := base
		x.Name, x.Action, x.Sources, x.Services = name, action, src, services
		return x
	}
	look := func(ps ...api.Policy) []string {
		c.Policies = ps
		if x := model.Validate(c); len(x) > 0 {
			t.Fatal(x)
		}
		var out []string
		for _, f := range Look(c, Facts{}).Findings {
			if f.Kind == api.SecurityFindingKindPolicy && f.Check != "unused-objects" {
				out = append(out, f.Id)
			}
		}
		return out
	}
	names := func(p api.Policy, f func(*api.Policy)) api.Policy { f(&p); return p }
	for title, x := range map[string]struct {
		in   []api.Policy
		want []string
	}{
		"block after allow":        {[]api.Policy{p("a", allow, l("net"), nil), p("b", deny, l("pcs"), l("ssh"))}, []string{"never-reached/b"}},
		"exception first":          {[]api.Policy{p("b", deny, l("pcs"), l("ssh")), p("a", allow, l("net"), nil)}, nil},
		"other address":            {[]api.Policy{p("a", allow, l("pc"), nil), p("b", deny, l("net"), nil)}, nil},
		"unknown contents":         {[]api.Policy{p("a", allow, l("net"), nil), p("b", deny, l("sites"), nil)}, nil},
		"same object, more ports":  {[]api.Policy{p("a", allow, l("sites"), l("web")), p("b", deny, l("sites"), l("https"))}, []string{"never-reached/b"}},
		"service with another":     {[]api.Policy{p("a", allow, nil, l("https")), p("b", deny, nil, l("web"))}, nil},
		"repeated later":           {[]api.Policy{p("a", allow, l("pc"), l("ssh")), p("b", allow, l("net"), nil)}, []string{"repeated/a"}},
		"something in between":     {[]api.Policy{p("a", allow, l("pc"), l("ssh")), p("x", deny, l("net"), l("ssh")), p("b", allow, l("net"), nil)}, nil},
		"nothing about it between": {[]api.Policy{p("a", allow, l("pc"), l("ssh")), p("x", deny, l("net"), l("telnet")), p("b", allow, l("net"), nil)}, []string{"repeated/a"}},
		"does something else": {[]api.Policy{names(p("a", allow, l("pc"), l("ssh")), func(p *api.Policy) { p.Log = model.Ptr(true) }),
			p("b", allow, l("net"), nil)}, nil},
		"joinable":           {[]api.Policy{p("a", allow, l("pc"), l("ssh")), p("b", allow, l("pc"), l("https"))}, []string{"joinable/b"}},
		"two differences":    {[]api.Policy{p("a", allow, l("pc"), l("ssh")), p("b", allow, l("sites"), l("https"))}, nil},
		"not next":           {[]api.Policy{p("a", allow, l("pc"), l("ssh")), p("x", deny, l("net"), l("telnet")), p("b", allow, l("pc"), l("https"))}, nil},
		"turned off is gone": {[]api.Policy{names(p("a", allow, nil, nil), func(p *api.Policy) { p.Disabled = model.Ptr(true) }), p("b", deny, l("pc"), nil)}, nil},
	} {
		if got := look(x.in...); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v instead of %v", title, got, x.want)
		} else if len(got) == 1 {
			fixed(t, c, got[0])
		}
	}
	look(p("a", allow, l("net"), nil), p("x", deny, l("sites"), nil), p("b", deny, l("pcs"), l("ssh")))
	if next := fixed(t, c, "never-reached/b"); next.Policies[0].Name != "b" || next.Policies[1].Name != "a" || len(next.Policies) != 3 {
		t.Error("not moved to the top")
	}
	look(p("a", allow, l("pc"), l("ssh")), p("b", allow, l("pc"), l("https", "ssh")))
	c.Policies[1].Services = l("https", "smtp")
	if next := fixed(t, c, "joinable/b"); len(next.Policies) != 1 || !slices.Equal(*next.Policies[0].Services, []string{"ssh", "https", "smtp"}) {
		t.Errorf("%+v", next.Policies)
	}
}

func TestUse(t *testing.T) {
	c := first()
	c.Addresses = []api.Address{{Name: "list", Type: api.AddressTypeFeed, Url: model.Ptr("https://example.com/list")}, {Name: "spare", Type: api.AddressTypeStatic, Values: l("192.168.1.9")}, {Name: "api", Type: api.AddressTypeDynamic}}
	c.Policies = append(c.Policies,
		api.Policy{Name: "to-list", From: "inside", To: "firewall", Action: allow, Sources: l("list")},
		api.Policy{Name: "old", From: "outside", To: "inside", Action: allow, Services: l("https"), Disabled: model.Ptr(true)},
		api.Policy{Name: "in", From: "outside", To: "inside", Action: allow, Services: l("https")},
		api.Policy{Name: "block", From: "outside", To: "inside", Action: deny})
	now := time.Now()
	long := now.Add(-40 * 24 * time.Hour)
	f := Facts{Now: now, Empty: map[string]bool{"list": true}, Ports: map[string][]string{"inside-to-internet": {"tcp 443", "udp 443"}},
		Usage: map[string]Use{"inside-to-internet": {Since: long, Last: now, Counted: true}, "to-list": {Since: long, Counted: true}, "old": {Since: long}, "in": {Since: long, Counted: true}, "block": {Since: long, Counted: true}}}
	r := Look(c, f)
	var got []string
	for _, x := range r.Findings {
		if x.Kind == api.SecurityFindingKindPolicy {
			got = append(got, x.Id)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"empty-object/to-list", "turned-off/old", "unused-objects/addresses", "unused/in", "wide/inside-to-internet"}) {
		t.Error(got)
	}
	find(t, r, "unused-objects/addresses").Fix(&c)
	if len(c.Addresses) != 2 {
		t.Errorf("%+v", c.Addresses)
	}
	if w := find(t, r, "wide/inside-to-internet"); w.Fix != nil {
		w.Fix(&c)
		if p := model.Validate(c); len(p) > 0 || len(*c.Policies[0].Services) != 2 {
			t.Error(p, c.Policies[0].Services)
		}
	} else {
		t.Error("no services for the ports")
	}
	f.Usage["in"] = Use{Since: now, Counted: true}
	f.Usage["old"] = Use{Since: now}
	if x := ids(Look(c, f)); slices.Contains(x, "unused/in") || slices.Contains(x, "turned-off/old") {
		t.Error(x)
	}
}

// The wide policy is the wrong one, so nobody should be told to keep only that.
func TestNarrowPolicyStaysNextToOpenOne(t *testing.T) {
	c := first()
	c.Policies = append(c.Policies,
		api.Policy{Name: "web", From: "outside", To: "inside", Action: allow, Services: l("https")},
		api.Policy{Name: "open", From: "outside", To: "inside", Action: allow})
	r := Look(c, Facts{})
	find(t, r, "open-to-internet/open")
	if slices.Contains(ids(r), "repeated/web") {
		t.Error(ids(r))
	}
}

// Blocking attackers in a home network, or its default route, do not make it
// the internet, and nobody gets advice to lock themselves out.
func TestBehindAnotherRouter(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0"})
	c.Zones[1].Name = "home"
	c.Zones = c.Zones[1:]
	c.Policies, c.Standards = nil, nil
	c.BlockAttackers = &api.BlockAttackers{Enabled: model.Ptr(true), Zones: l("home")}
	behind := Facts{Behind: map[string]bool{"home": true}}
	for _, id := range ids(Look(c, behind)) {
		if strings.Contains(id, "internet") {
			t.Errorf("found %s", id)
		}
	}
	if f := find(t, Look(c, Facts{}), "management-from-internet/home"); f.Fix != nil || f.Importance != high || !strings.Contains(f.Text, "only way") {
		t.Errorf("with a public address: %+v", f)
	}

	c = first()
	c.Zones[0].Access = &[]api.ZoneAccess{api.ZoneAccessHttps, api.ZoneAccessDns}
	r := Look(c, Facts{Behind: map[string]bool{"outside": true}})
	if f := find(t, r, "management-from-internet/outside"); f.Fix == nil || f.Importance != medium || strings.Contains(f.Title, "internet") {
		t.Errorf("between two routers: %+v", f)
	}
	c.Radius = &api.Radius{Enabled: model.Ptr(true), From: l("outside")}
	if f := find(t, Look(c, Facts{Behind: map[string]bool{"outside": true}}), "service-from-internet/radius-outside"); f.Importance != low || strings.Contains(f.Title, "internet") {
		t.Errorf("between two routers: %+v", f)
	}
	if f := find(t, r, "service-from-internet/dns-outside"); f.Importance != low {
		t.Errorf("between two routers: %+v", f)
	}
}

func TestManaged(t *testing.T) {
	addr := func(name string, v ...string) api.Address {
		return api.Address{Name: name, Type: api.AddressTypeStatic, Values: &v}
	}
	rule := func(action api.PolicyAction, from ...string) api.Policy {
		p := api.Policy{Name: "p", From: "inside", To: "firewall", Action: action}
		if len(from) > 0 {
			p.Sources = &from
		}
		return p
	}
	for i, x := range []struct {
		access   bool
		policies []api.Policy
		want     Way
	}{
		{true, nil, Open},
		{false, nil, Closed},
		{true, []api.Policy{rule(deny, "some")}, Some},
		{true, []api.Policy{rule(deny, "all")}, Closed},
		{true, []api.Policy{rule(deny, "low"), rule(deny, "high")}, Closed},
		{false, []api.Policy{rule(allow, "all")}, Open},
		{false, []api.Policy{rule(allow, "some"), rule(deny)}, Some},
		{false, []api.Policy{rule(deny, "some"), rule(allow, "some"), rule(deny)}, Closed},
		{false, []api.Policy{rule(deny, "more"), rule(allow, "some"), rule(deny)}, Closed},
		{false, []api.Policy{rule(deny, "some"), rule(allow, "more"), rule(deny)}, Some},
	} {
		c := first()
		c.Addresses = []api.Address{addr("some", "192.168.1.5"), addr("more", "192.168.1.0/24"), addr("all", "0.0.0.0/0", "::/0"), addr("low", "0.0.0.0/1", "::/0"), addr("high", "128.0.0.0/1")}
		if !x.access {
			c.Zones[1].Access = nil
		}
		c.Policies = x.policies
		if got := Managed(c)["eth1"]; got != [2]Way{x.want, x.want} {
			t.Errorf("%d: %v, want %v", i, got, x.want)
		}
	}
	c := first()
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "br0", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeNone}, api.Interface{Name: "wlan0", Type: api.InterfaceTypeWifi, Mode: api.InterfaceModeStatic})
	c.Zones[1].Interfaces = append(c.Zones[1].Interfaces, "br0", "wlan0")
	if m := Managed(c); len(m) != 1 {
		t.Errorf("without an address or off: %v", m)
	}
}

func TestWeakEncryption(t *testing.T) {
	c := first()
	c.Backups = &[]api.BackupPlace{{Name: "nas", Type: api.BackupPlaceTypeFtp}}
	c.Telemetry = &api.Telemetry{Snmp: &api.Snmp{Enabled: model.Ptr(true), Community: model.Ptr("public")}}
	r := Look(c, Facts{})
	if f := find(t, r, "weak-encryption/backups.type.nas"); f.Importance != medium || !slices.Equal(*f.Path, []string{"backups", "nas", "type"}) {
		t.Errorf("%+v", f)
	}
	find(t, r, "weak-snmp")
	if slices.Contains(ids(r), "weak-encryption/telemetry.snmp.community") {
		t.Error("SNMP is reported twice")
	}
	// Accepting one is a part of the configuration, so its name must be valid there.
	for _, f := range r.Findings {
		c.SecurityCheck = &api.SecurityCheck{Accepted: &[]api.AcceptedFinding{{Finding: f.Id}}}
		for _, p := range model.Validate(c) {
			if p.Path[0] == "securityCheck" {
				t.Errorf("%s: %s", f.Id, p.Message)
			}
		}
	}
}
