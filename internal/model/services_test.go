package model

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestKnownServices(t *testing.T) {
	if n := len(KnownServices()); n < 200 {
		t.Fatalf("only %d services", n)
	}
	var categories []string
	for _, c := range ServiceCategories {
		categories = append(categories, c.Name)
	}
	seen := map[string]bool{}
	for _, k := range KnownServices() {
		if seen[k.Name] {
			t.Errorf("%s is there twice", k.Name)
		}
		seen[k.Name] = true
		if !regexp.MustCompile(`^[a-z][a-z0-9-]*$`).MatchString(k.Name) || k.Title == "" || !slices.Contains(categories, k.Category) {
			t.Errorf("%+v", k)
		}
	}
	// The usual checks find wrong ports, protocols and members.
	c := Effective(Config{})
	v := &checker{c: c}
	v.services(keys(v, "services", c.Services, func(s api.Service) string { return s.Name }, nameRE, nameRule))
	if len(v.problems) > 0 {
		t.Error(v.problems)
	}
	if n := len(Effective(c).Services); n != len(c.Services) {
		t.Errorf("a second time makes %d services of %d", n, len(c.Services))
	}
}

func TestOwnServiceTakesThePlace(t *testing.T) {
	c := Config{Services: []api.Service{{Name: "https", Protocol: "tcp", Ports: &[]string{"8443"}}}}
	var found []api.Service
	for _, s := range Effective(c).Services {
		if s.Name == "https" {
			found = append(found, s)
		}
	}
	if len(found) != 1 || (*found[0].Ports)[0] != "8443" || len(c.Services) != 1 {
		t.Error(found, c.Services)
	}
}

func TestForwardKnownService(t *testing.T) {
	for _, x := range []struct{ port, protocol, want string }{
		{"https", "tcp", "443"}, {"dns", "udp", "53"}, {"dns", "tcp", "53"}, {"steam", "tcp", "27014-27050"},
		{"https", "udp", ""}, {"web", "tcp", ""}, {"ping", "tcp", ""}, {"nothing", "tcp", ""},
	} {
		l, err := ForwardPorts(Config{}, api.DestinationNat{Port: x.port, Protocol: api.DestinationNatProtocol(x.protocol)})
		if strings.Join(l, ",") != x.want || (err == nil) != (x.want != "") {
			t.Errorf("%s %s: %v %v", x.port, x.protocol, l, err)
		}
	}
}
