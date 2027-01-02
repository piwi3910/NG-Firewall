package objects

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestObjectsThatFollow(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "objects.json"), func() {})
	m.addresses = func(i string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24"), netip.MustParsePrefix("fe80::1/64")}, nil
	}
	m.run = func(_ context.Context, command ...string) ([]byte, error) {
		switch s := strings.Join(command, " "); {
		case strings.Contains(s, "neigh"):
			return []byte(`[{"dst":"192.168.1.7","lladdr":"02:00:00:00:00:01","state":["STALE"]},{"dst":"192.168.1.8","lladdr":"02:00:00:00:00:02"},{"dst":"192.168.1.9","lladdr":"02:00:00:00:00:01","state":["FAILED"]}]`), nil
		case strings.Contains(s, "-4 route show table all proto static"):
			return []byte(`[{"dst":"default","dev":"eth1"},{"dst":"10.5.0.0/16","dev":"eth1"},{"dst":"10.6.0.0/16","dev":"eth0"},{"dst":"10.7.0.1","dev":"eth1"}]`), nil
		case strings.Contains(s, "show ip route tag 3 json"):
			return []byte(`{"10.9.0.0/16":[{"selected":true}],"0.0.0.0/0":[{"selected":true}],"10.10.0.0/16":[{"protocol":"bgp"}]}`), nil
		}
		return nil, nil
	}
	c := model.Config{
		Zones:   []api.Zone{{Name: "lan", Interfaces: []string{"eth1"}}},
		Tags:    &[]api.Tag{{Name: "far", Number: 3}},
		Devices: []api.Device{{Name: "phone", Macs: &[]string{"02-00-00-00-00-01"}, Addresses: &[]string{"192.168.1.50"}}},
		Routes:  []api.Route{{Destination: "10.8.0.0/16", Gateway: "192.168.1.2", Tag: model.Ptr("far")}},
		Routing: &api.Routing{Rip: &api.Rip{Interfaces: &[]api.RipInterface{{Interface: "eth1"}}}},
		Addresses: []api.Address{
			{Name: "z", Type: "zone", Zones: &[]string{"lan"}}, {Name: "d", Type: "device", Devices: &[]string{"phone"}}, {Name: "t", Type: "tag", Tags: &[]string{"far"}},
			{Name: "g", Type: "group", Members: &[]string{"d", "t"}},
		},
	}
	m.Define(c)
	m.refreshDue(t.Context())
	for name, want := range map[string]string{
		"z": "10.5.0.0/16 10.7.0.1 192.168.1.0/24", "d": "192.168.1.7 192.168.1.50", "t": "10.8.0.0/15", "g": "10.8.0.0/15 192.168.1.7 192.168.1.50",
	} {
		if got := strings.Join(words(m.Resolve(c)[name]), " "); got != want {
			t.Errorf("%s has %s and not %s", name, got, want)
		}
	}
	if got := fmt.Sprint(MACs(c, "g")); got != "[02:00:00:00:00:01]" {
		t.Error(got)
	}
}

func words(rs []ipset.Range) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.String())
	}
	return out
}
