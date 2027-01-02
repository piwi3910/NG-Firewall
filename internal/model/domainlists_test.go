package model

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func withLists() Config {
	c := ready()
	c.DomainLists = &[]api.DomainList{
		{Name: "games", Domains: &[]string{"play.example.com", "fun.example.org"}},
		{Name: "kids", Domains: &[]string{"social.example.com"}, Members: &[]string{"games"}},
	}
	return c
}

func TestDomainListsEverywhere(t *testing.T) {
	c := withLists()
	mix := func() *[]string { return &[]string{"lan", "kids", "fun.example.org"} }
	c.Proxy = &api.ProxyServer{BlockSites: &[]string{"kids", "example.net/games", "*/ads/"}}
	c.WebFilters = &[]api.WebFilter{{Name: "school", Block: mix(), Allow: mix()}}
	c.DnsFilter = &api.DnsFilter{Allow: mix(), Suspicious: &api.DnsSuspicious{Ignore: mix()},
		Groups: &[]api.DnsGroup{{Name: "tablets", Networks: &[]string{"192.168.1.9"}, Allow: mix()}}}
	c.Decryption = &api.Decryption{ExceptHosts: mix(), Ports: &[]string{"https", "8443", "https-alt", "9000-9010"}}
	c.Antivirus = &api.Antivirus{ExceptHosts: mix(), Ports: &[]string{"http", "http-alt"}}
	if p := Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	before := Clone(c)
	e := Effective(c)
	if !reflect.DeepEqual(before, c) {
		t.Error("the configuration itself changed")
	}
	want := []string{"lan", "social.example.com", "play.example.com", "fun.example.org"}
	for _, f := range domainFields(&e) {
		w := want
		if f.path[0] == "proxy" {
			w = append(slices.Clone(want[1:]), "example.net/games", "*/ads/")
		}
		if !slices.Equal(**f.list, w) {
			t.Errorf("%s: %q", strings.Join(f.path, " "), **f.list)
		}
	}
	if n := len(domainFields(&e)); n != 8 {
		t.Errorf("%d settings take domain lists", n)
	}
	if got := DecryptPorts(e); !slices.Equal(got, []string{"443", "8443", "9000-9010"}) {
		t.Error(got)
	}
	if got := WebPorts(e); !slices.Equal(got, []string{"80", "8080"}) {
		t.Error(got)
	}
	// The expansion is stable, because parts of the software do it again.
	if again := Effective(e); !reflect.DeepEqual(again.Decryption, e.Decryption) || !reflect.DeepEqual(again.WebFilters, e.WebFilters) {
		t.Error("a second time gives something else")
	}
}

func TestWrongDomainLists(t *testing.T) {
	for want, change := range map[string]func(c *Config){
		"cannot belong to itself": func(c *Config) { (*c.DomainLists)[0].Members = &[]string{"kids"} },
		"Add at least one domain": func(c *Config) { (*c.DomainLists)[0].Domains = nil },
		"is not a domain":         func(c *Config) { (*c.DomainLists)[0].Domains = &[]string{"example.com/games"} },
		`"A.example" is listed twice`: func(c *Config) {
			(*c.DomainLists)[0].Domains = &[]string{"a.example", "A.example"}
		},
		`There is no domain list named "none"`: func(c *Config) { (*c.DomainLists)[1].Members = &[]string{"none"} },
		`"kids" is listed twice`:               func(c *Config) { c.Decryption = &api.Decryption{ExceptHosts: &[]string{"kids", "kids"}} },
		"dns-udp has no TCP ports":             func(c *Config) { c.Decryption = &api.Decryption{Ports: &[]string{"dns-udp"}} },
		`"no-such" is not a port`:              func(c *Config) { c.Antivirus = &api.Antivirus{Ports: &[]string{"no-such"}} },
		"is for encrypted connections":         func(c *Config) { c.Antivirus = &api.Antivirus{Enabled: Ptr(true), Ports: &[]string{"https"}} },
	} {
		c := withLists()
		change(&c)
		if p := Validate(c); !slices.ContainsFunc(p, func(p api.Problem) bool { return strings.Contains(p.Message, want) }) {
			t.Errorf("%s: %v", want, p)
		}
	}
}

func TestKeepDomains(t *testing.T) {
	c := withLists()
	entered := []string{"kids", "nas.example.com"}
	for _, x := range []struct{ now, want []string }{
		{[]string{"Play.example.com", "fun.example.org", "social.example.com.", "nas.example.com"}, entered},
		{[]string{"play.example.com", "fun.example.org", "social.example.com", "new.example"}, []string{"kids", "new.example"}},
		{[]string{"play.example.com", "nas.example.com"}, []string{"play.example.com", "nas.example.com"}},
	} {
		if got := KeepDomains(c, entered, x.now); !slices.Equal(got, x.want) {
			t.Errorf("%q became %q", x.now, got)
		}
	}
}

func TestLeftAndRenamedDomainLists(t *testing.T) {
	old := withLists()
	old.Decryption = &api.Decryption{ExceptHosts: &[]string{"kids", "lan"}}
	c := Clone(old)
	c.DomainLists = nil
	if p := LeftDomains(old, c); len(p) != 1 || !strings.Contains(p[0].Message, `"kids"`) {
		t.Error(p)
	}
	c, err := RenameEntry(old, "", "domainLists", "kids", "children")
	if err != nil || (*c.Decryption.ExceptHosts)[0] != "children" {
		t.Error(err, c.Decryption)
	}
	if p := LeftDomains(old, c); len(p) != 0 {
		t.Error(p)
	}
}
