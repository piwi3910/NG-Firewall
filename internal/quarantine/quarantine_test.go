package quarantine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const macA, macB = "02:00:00:00:00:0a", "02:00:00:00:00:0b"

var (
	first   = netip.MustParseAddr("192.0.2.10")
	second  = netip.MustParseAddr("192.0.2.11")
	six     = netip.MustParseAddr("2001:db8::a")
	router  = netip.MustParseAddr("192.0.2.254")
	far     = netip.MustParseAddr("10.9.0.5")
	outside = netip.MustParseAddr("198.51.100.1")
	own     = netip.MustParseAddr("192.0.2.1")
)

type world struct {
	*Manager
	nft        string
	cut        []netip.Addr
	neighbours []Neighbour
	events     []events.Event
}

func config() model.Config {
	return model.Config{
		Zones:      []api.Zone{{Name: "staff", Interfaces: []string{"lan0"}}, {Name: "servers", Interfaces: []string{"lan1"}}},
		Quarantine: &api.Quarantine{Enabled: model.Ptr(true), Zones: &[]string{"staff"}},
	}
}

func start(t *testing.T, dir string, c model.Config) *world {
	model.Modernize(&c)
	w := &world{Manager: New(dir)}
	w.Nft = func(_ context.Context, s string) error { w.nft = s; return nil }
	w.Cut = func(_ context.Context, match func(netip.Addr) bool) error {
		for _, a := range []netip.Addr{first, second, six, router, far} {
			if match(a) {
				w.cut = append(w.cut, a)
			}
		}
		return nil
	}
	w.neighbours = []Neighbour{{first, "lan0", macA}, {six, "lan0", macA}, {second, "lan0", macB}, {router, "lan0", "02:00:00:00:00:0c"}}
	w.Neighbours = func(context.Context) ([]Neighbour, error) { return w.neighbours, nil }
	w.Contents = func(model.Config) objects.Contents { return objects.Contents{"boss": {{From: second, To: second}}} }
	w.Find = func(_ context.Context, a netip.Addr) (Place, error) {
		for _, n := range w.neighbours {
			if n.Addr == a {
				return Place{Interface: n.Interface, MAC: n.MAC, Gateway: a == router}, nil
			}
		}
		return Place{Interface: "lan0", Outside: a == outside, Own: a == own}, nil
	}
	events.Subscribe(func(e events.Event) { w.events = append(w.events, e) })
	w.Running(c)
	return w
}

func (w *world) kinds() string {
	var out []string
	for _, e := range w.events {
		out = append(out, e.Kind)
	}
	return strings.Join(out, " ")
}

// see plays an entry of the traffic log and what Run does with it.
func (w *world) see(t *testing.T, kind api.EventKind, from netip.Addr, severity api.IpsSeverity, action api.EventAction) {
	t.Helper()
	w.Event(api.Event{Kind: kind, Source: model.Ptr(from.String()), Destination: model.Ptr("203.0.113.9"), Severity: &severity, Action: &action, Signature: model.Ptr("Bad thing"), List: model.Ptr("drop")})
	for {
		select {
		case f := <-w.findings:
			w.judge(t.Context(), f)
			continue
		default:
		}
		break
	}
	if err := w.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestAttack(t *testing.T) {
	dir := t.TempDir()
	w := start(t, dir, config())
	w.see(t, api.EventKindIps, first, api.IpsSeverityMajor, api.EventActionBlock)
	s := w.Status().Devices
	if len(s) != 1 || s[0].Id != macA || !slices.Equal(s[0].Addresses, []string{first.String(), six.String()}) || !strings.Contains(s[0].Text, "Bad thing") {
		t.Fatalf("%+v", s)
	}
	for _, want := range []string{macA + " timeout 3", first.String() + " timeout 3", six.String() + " timeout 3"} {
		if !strings.Contains(w.nft, want) {
			t.Errorf("no %q in\n%s", want, w.nft)
		}
	}
	if !slices.Contains(w.cut, first) || !slices.Contains(w.cut, six) || slices.Contains(w.cut, second) {
		t.Errorf("connections of %v ended", w.cut)
	}
	w.see(t, api.EventKindIps, first, api.IpsSeverityMajor, api.EventActionBlock)
	if k := w.kinds(); k != "attack quarantine" {
		t.Errorf("events: %s", k)
	}

	// Another device takes over the address. It is not cut off.
	w.neighbours[0].MAC = macB
	if err := w.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.nft, first.String()+" ") || !strings.Contains(w.nft, macA) {
		t.Errorf("after the address moved:\n%s", w.nft)
	}
	w.cut = nil
	w.neighbours[0].MAC = macA
	if err := w.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.cut, []netip.Addr{first}) {
		t.Errorf("connections of %v ended when the device got the address back", w.cut)
	}

	// It survives a restart, and new rules begin with it.
	again := start(t, dir, config())
	r := render.Rendered{Quarantine: &[]render.Isolated{}}
	again.Placed(config(), &r)
	if len(*r.Quarantine) != 1 {
		t.Errorf("after a restart: %+v", *r.Quarantine)
	}

	// Somebody lets it go, and then it is left alone for a while.
	if err := w.Release(t.Context(), first.String(), "ann"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.nft, macA) || !strings.HasSuffix(w.kinds(), "quarantine-over") {
		t.Errorf("not released: %s\n%s", w.kinds(), w.nft)
	}
	if err := w.Release(t.Context(), macA, "ann"); !errors.Is(err, ErrNotFound) {
		t.Errorf("released twice: %v", err)
	}
	w.see(t, api.EventKindIps, first, api.IpsSeverityCritical, api.EventActionBlock)
	if n := len(w.Status().Devices); n != 0 {
		t.Error("back at once after a release")
	}
	d, err := w.Add(t.Context(), strings.ToUpper(macA), model.Ptr(5), "", "", "ann")
	if err != nil || model.Str(d.By) != "ann" || time.Until(d.Until) > 5*time.Minute {
		t.Errorf("by hand: %+v %v", d, err)
	}
}

func TestWhoStaysOut(t *testing.T) {
	c := config()
	c.Quarantine.Exceptions = &[]string{"boss"}
	w := start(t, t.TempDir(), c)
	for _, a := range []netip.Addr{second, router, outside, own} {
		w.see(t, api.EventKindIps, a, api.IpsSeverityCritical, api.EventActionAlert)
	}
	w.see(t, api.EventKindIps, first, api.IpsSeverityMinor, api.EventActionAlert)
	w.see(t, api.EventKindThreat, first, api.IpsSeverityCritical, api.EventActionDeny)
	if s := w.Status().Devices; len(s) != 0 {
		t.Errorf("%+v", s)
	}
	// Three senders that are not the firewall itself, and nothing for the rest.
	if k := w.kinds(); k != "attack attack attack" {
		t.Errorf("events: %s", k)
	}
	w.events = nil
	w.see(t, api.EventKindIps, netip.MustParseAddr("198.51.100.1"), api.IpsSeverityCritical, api.EventActionBlock)
	if len(w.events) != 0 {
		t.Error("an attack from outside that was stopped is no news")
	}
	for a, want := range map[string]string{"192.0.2.11": "override", "192.0.2.254": "router", "192.0.2.1": "itself", "nobody": "neither"} {
		var no Refusal
		if _, err := w.Add(t.Context(), a, nil, "", "", "ann"); !errors.As(err, &no) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", a, err)
		}
	}
	// Behind another router only the IP address is known.
	c.Quarantine.Reasons = &[]api.QuarantineReasons{"threat"}
	model.Modernize(&c)
	w.Running(c)
	w.see(t, api.EventKindThreat, far, "", api.EventActionDeny)
	if s := w.Status().Devices; len(s) != 1 || s[0].Id != far.String() || s[0].Mac != nil {
		t.Errorf("%+v", s)
	}
	if got, _ := w.Which(c, "", outside, far); got != far {
		t.Errorf("the policy test finds %v", got)
	}
}

func TestManyAlerts(t *testing.T) {
	c := config()
	c.Quarantine = nil
	w := start(t, t.TempDir(), c)
	a := netip.MustParseAddr("192.0.2.100")
	for range 60 {
		w.see(t, api.EventKindIps, a, api.IpsSeverityMajor, api.EventActionAlert)
		a = a.Next()
	}
	if len(w.events) != maxAlerts+1 {
		t.Errorf("%d alerts", len(w.events))
	}
}

func TestMembersAgree(t *testing.T) {
	a, b := start(t, t.TempDir(), config()), start(t, t.TempDir(), config())
	a.see(t, api.EventKindIps, first, api.IpsSeverityMajor, api.EventActionBlock)
	b.Import(a.Export())
	if a.Digest() != b.Digest() || len(b.Status().Devices) != 1 {
		t.Error("the other member does not know it")
	}
	if err := b.Release(t.Context(), macA, "ann"); err != nil {
		t.Fatal(err)
	}
	a.Import(b.Export())
	if a.Digest() != b.Digest() || len(a.Status().Devices) != 0 {
		t.Error("the release did not reach the other member")
	}
}

func TestBlock(t *testing.T) {
	c := config()
	c.Zones = append(c.Zones, api.Zone{Name: "internet", Interfaces: []string{"wan0"}})
	c.BlockAttackers = &api.BlockAttackers{Enabled: model.Ptr(true), Zones: &[]string{"internet"}, Reasons: &[]api.BlockAttackersReasons{"sign-in", "attack"}}
	w := start(t, t.TempDir(), c)
	w.Find = func(_ context.Context, a netip.Addr) (Place, error) {
		if a == first {
			return Place{Interface: "lan0", MAC: macA}, nil
		}
		return Place{Interface: "wan0", Outside: true}, nil
	}
	w.Near = func(_ context.Context, p netip.Prefix) bool { return p.Contains(netip.MustParseAddr("2001:db8:7::1")) }
	var noted []string
	w.Note = func(kind, name, _ string) { noted = append(noted, kind+" "+name) }
	w.Failed("2001:db8:66:1::/64")
	w.Failed("2001:db8:7::/64")
	w.Failed(first.String())
	w.see(t, api.EventKindIps, outside, api.IpsSeverityMajor, api.EventActionBlock)
	var got []string
	for _, x := range w.Blocked().Senders {
		got = append(got, x.Address)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{outside.String(), "2001:db8:66:1::/64"}) {
		t.Errorf("blocked: %v", got)
	}
	if n := len(w.Status().Devices); n != 0 || len(w.events) != 0 {
		t.Errorf("%d devices in quarantine, events: %s", n, w.kinds())
	}
	if !strings.Contains(w.nft, "blocked_ip6 { 2001:db8:66:1::/64 timeout 3") || !strings.Contains(w.nft, "blocked_ip4 { 198.51.100.1/32 timeout 3") {
		t.Errorf("the kernel got\n%s", w.nft)
	}
	if !w.IsBlocked(c, netip.MustParseAddr("2001:db8:66:1::9")) || w.IsBlocked(c, first) {
		t.Error("the policy test is wrong")
	}
	if err := w.Unblock(t.Context(), "2001:db8:66:1::/64"); err != nil {
		t.Fatal(err)
	}
	w.Failed("2001:db8:66:1::/64")
	w.see(t, api.EventKindIps, outside, api.IpsSeverityMajor, api.EventActionBlock)
	if n := len(w.Blocked().Senders); n != 1 {
		t.Errorf("%d blocked after one was let back", n)
	}
	// Each one is in the log once, however often it tries.
	slices.Sort(noted)
	if want := []string{"sender-blocked 198.51.100.1", "sender-blocked 2001:db8:66:1::/64", "sender-over 2001:db8:66:1::/64"}; !slices.Equal(noted, want) {
		t.Errorf("the log has %q", noted)
	}
	if err := w.Unblock(t.Context(), "192.0.2.77"); !errors.Is(err, ErrNotBlocked) {
		t.Error(err)
	}
}

// Unusual behaviour only cuts a device off where that is chosen, and its alerts
// do not hold back those about attacks.
func TestUnusual(t *testing.T) {
	c := config()
	c.Reporting = &api.Reporting{Enabled: model.Ptr(true)}
	c.Behaviour = &api.Behaviour{Enabled: model.Ptr(true)}
	c.Quarantine.Reasons = &[]api.QuarantineReasons{"attack", "scan"}
	w := start(t, t.TempDir(), c)
	for a, n := second, 0; n < maxAlerts+5; a, n = a.Next(), n+1 {
		w.tell(Finding{Addr: a, Reason: "country", kind: "behaviour"})
	}
	w.events = nil
	w.Unusual(first, "country", "It is in Brazil", false)
	w.see(t, api.EventKindIps, first, api.IpsSeverityMajor, api.EventActionBlock)
	if k := w.kinds(); k != "attack quarantine" {
		t.Errorf("after many alerts about behaviour: %s", k)
	}

	w = start(t, t.TempDir(), c)
	w.Unusual(first, "country", "It is in Brazil", false)
	w.see(t, "", first, "", "")
	if w.kinds() != "behaviour" || len(w.Status().Devices) != 0 {
		t.Errorf("%s, %+v", w.kinds(), w.Status())
	}
	w.Unusual(first, "scan", "It tries all addresses", true)
	w.see(t, "", first, "", "")
	if why, in := w.Holds(macA); !in || why != "scan" || w.kinds() != "behaviour quarantine" {
		t.Errorf("%s, %s", why, w.kinds())
	}
}

func TestOverALimit(t *testing.T) {
	c := config()
	block := api.PolicyGuardThenBlock
	c.Policies = []api.Policy{
		{Name: "calm", Action: "continue", Guard: &api.PolicyGuard{NewPerMinute: model.Ptr(30), Scans: model.Ptr(9)}},
		{Name: "strict", Action: "continue", Guard: &api.PolicyGuard{NewPerMinute: model.Ptr(30), Then: &block}},
	}
	c.Quarantine.Reasons = &[]api.QuarantineReasons{"scan"}
	w := start(t, t.TempDir(), c)
	over := func(policy string, limit api.EventLimit, from string) {
		w.Event(api.Event{Kind: api.EventKindPolicy, Policy: &policy, Limit: &limit, Source: &from})
		for len(w.findings) > 0 {
			w.judge(t.Context(), <-w.findings)
		}
	}
	over("calm", api.EventLimitNew, first.String())
	if len(w.events) != 0 {
		t.Errorf("a busy device raises an alert: %s", w.kinds())
	}
	over("strict", api.EventLimitNew, first.String())
	over("calm", api.EventLimitScan, outside.String())
	if n := len(w.Status().Devices); n != 0 || len(w.events) != 1 {
		t.Errorf("%d devices in quarantine, events: %s", n, w.kinds())
	}
	// A neighbour on the line to the internet looks like a device inside.
	c.SourceNat = []api.SourceNat{{Name: "internet", To: "servers"}}
	model.Modernize(&c)
	w.Running(c)
	if !w.isUplink("lan1") || w.isUplink("lan0") {
		t.Error("the way to the internet is not known")
	}
	over("calm", api.EventLimitScan, first.String())
	if d := w.Status().Devices; len(d) != 1 || !strings.Contains(d[0].Text, "more than 9 different") {
		t.Errorf("after a scan: %v", d)
	}
}
