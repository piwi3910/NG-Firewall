package engine

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func wan(addrs ...string) func(string) ([]netip.Addr, error) {
	return func(name string) ([]netip.Addr, error) {
		if name != "eth0" {
			return nil, errors.New("not connected")
		}
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

func same(f func(*model.Config) error) func(*model.Config) error { return f }

func names(ps []api.Policy, from string) string {
	var out []string
	for _, p := range ps {
		if p.From == from {
			out = append(out, p.Name+">"+p.To+":"+string(p.Action))
		}
	}
	return strings.Join(out, " ")
}

func TestAddPhone(t *testing.T) {
	e := open(t, t.TempDir(), &fakeSystem{})
	if _, err := e.Change(t.Context(), "admin", "", 0, func(c *model.Config) error {
		mode := api.IpsModeBlock
		c.Policies = []api.Policy{
			{Name: "tv", From: "inside", To: "outside", Action: api.PolicyActionDeny, Sources: &[]string{"tv"}},
			{Name: "no-mail", From: "inside", To: "outside", Action: api.PolicyActionReject, Services: &[]string{"ssh"}},
			{Name: "out", From: "inside", To: "outside", Action: api.PolicyActionAllow, Ips: &mode},
		}
		c.Addresses = []api.Address{{Name: "tv", Type: api.AddressTypeStatic, Values: &[]string{"192.168.1.7"}}}
		c.DestinationNat = []api.DestinationNat{{Name: "game", From: "outside", Protocol: "udp", Port: "51820", Target: "192.168.1.9"}}
		c.Routes = append(c.Routes, api.Route{Destination: "10.48.0.0/16", Gateway: "192.168.1.2"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Somebody works on the draft at the same time.
	d := rename(t, e, "edge")
	at := wan("203.0.113.9")
	if s := e.PhoneVPN(at); s.Ready || *s.Address != "203.0.113.9" || model.Str(s.Zone) != "inside" || len(s.Warnings) != 1 {
		t.Errorf("before: %+v", s)
	}
	out, err := e.AddPhone(t.Context(), "admin", api.PhoneRequest{Name: "anna"}, at, same)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.49.86.2/32", "DNS = 10.49.86.1", "AllowedIPs = 0.0.0.0/0", "Endpoint = 203.0.113.9:51821"} {
		if !strings.Contains(*out.Config, want) {
			t.Errorf("%q is not in\n%s", want, *out.Config)
		}
	}
	c := e.View()
	if got := names(c.Policies, "phones"); got != "phones-inside>inside:allow phones-no-mail>outside:reject phones-out>outside:allow" {
		t.Error(got)
	}
	if p := find(c.Policies, func(p api.Policy) bool { return p.Name == "phones-out" }); p.Ips == nil {
		t.Error("the inspection was lost")
	}
	if c.System.Hostname != "kvguard" {
		t.Error("the draft of somebody else was committed")
	}
	soon := time.Now().Add(time.Hour).Format(time.RFC3339)
	inet := api.PhoneRequestReachInternet
	if _, err := e.AddPhone(t.Context(), "admin", api.PhoneRequest{Name: "bob", Expires: &soon, Reach: &inet}, at, same); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AddPhone(t.Context(), "admin", api.PhoneRequest{Name: "tablet"}, at, same); err != nil {
		t.Fatal(err)
	}
	c = e.View()
	if got := names(c.Policies, "vpn-guests"); got != "vpn-guests-no-mail>outside:reject vpn-guests-out>outside:allow" {
		t.Error(got)
	}
	d = e.Draft()
	if len(d.Problems) > 0 || len(d.Changes) != 1 || d.Changes[0].Path[0] != "system" {
		t.Errorf("draft: %+v %+v", d.Problems, d.Changes)
	}
	if n := len(model.Peers(*interfaceNamed(&c, PhoneTunnel))); n != 2 {
		t.Errorf("%d phones", n)
	}
	var refused *VPNError
	past := "2020-01-01T00:00:00Z"
	for _, bad := range []api.PhoneRequest{{Name: "anna"}, {Name: "late", Expires: &past}} {
		if _, err := e.AddPhone(t.Context(), "admin", bad, at, same); !errors.As(err, &refused) {
			t.Errorf("%s: %v", bad.Name, err)
		}
	}
	if s := e.PhoneVPN(wan("203.0.113.77")); !s.Ready || len(s.Warnings) != 1 {
		t.Errorf("moved: %+v", s)
	}
}

func TestOutsideAddress(t *testing.T) {
	c := first()
	named := model.Clone(c)
	named.DynamicDns = &[]api.DynamicDns{{Hostname: "home.example.com", Interface: "eth0"}}
	for _, x := range []struct {
		c     model.Config
		addrs []string
		want  string
		warn  string
	}{
		{c, []string{"203.0.113.9"}, "203.0.113.9", "dynamic DNS"},
		{c, []string{"100.64.1.2", "fe80::1"}, "", "Tailscale"},
		{c, []string{"100.64.1.2", "2a01:db8::1"}, "2a01:db8::1", "IPv6"},
		{named, []string{"203.0.113.9"}, "home.example.com", ""},
		{named, []string{"192.168.0.2"}, "home.example.com", "Another router"},
	} {
		got, warn := outsideAddress(x.c, wan(x.addrs...))
		if got != x.want || (x.warn == "") != (len(warn) == 0) || x.warn != "" && !slices.ContainsFunc(warn, func(w string) bool { return strings.Contains(w, x.warn) }) {
			t.Errorf("%v: %q %q", x.addrs, got, warn)
		}
	}
}
