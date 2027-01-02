package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTagChecks(t *testing.T) {
	good := Config{
		Zones:     []api.Zone{{Name: "lan"}},
		Tags:      &[]api.Tag{{Name: "voice", Number: 1, Community: Ptr("65001:1")}, {Name: "bulk", Number: 2}},
		Addresses: []api.Address{{Name: "far", Type: "tag", Tags: &[]string{"bulk"}}, {Name: "both", Type: "group", Members: &[]string{"far"}}},
	}
	for _, x := range []struct {
		want   string
		change func(c *Config)
	}{
		{"", func(*Config) {}},
		{"number from 1 to 4095", func(c *Config) { c.Tags = &[]api.Tag{{Name: "voice", Number: 4096}, {Name: "bulk", Number: 2}} }},
		{"number of voice already", func(c *Config) { c.Tags = &[]api.Tag{{Name: "voice", Number: 2}, {Name: "bulk", Number: 2}} }},
		{"belong to voice already", func(c *Config) {
			c.Tags = &[]api.Tag{{Name: "voice", Number: 1}, {Name: "bulk", Number: 2, RouteNumber: Ptr(int64(1))}}
		}},
		{"not a community", func(c *Config) { c.Tags = &[]api.Tag{{Name: "bulk", Number: 2, Community: Ptr("65001:99999")}} }},
		{"no tag", func(c *Config) { c.Tagging = &[]api.TagRule{{Name: "a", Tag: "gone"}} }},
		{"Add a zone", func(c *Config) { c.Addresses = append(c.Addresses, api.Address{Name: "z", Type: "zone"}) }},
		{"follows the destinations of routes", func(c *Config) { c.Routes = []api.Route{{Destination: "both", Gateway: "10.0.0.1"}} }},
		{"cannot depend on a tag", func(c *Config) {
			c.SourceNat = []api.SourceNat{{Name: "n", To: "lan", InsidePrefix: Ptr("fd00::/64"), OutsidePrefix: Ptr("2001:db8::/64"), Tags: &[]string{"bulk"}}}
		}},
	} {
		c := good
		x.change(&c)
		v := &checker{c: c}
		v.tags()
		var got []string
		for _, p := range v.problems {
			got = append(got, p.Message)
		}
		if s := strings.Join(got, "; "); (x.want == "") != (s == "") || !strings.Contains(s, x.want) {
			t.Errorf("want %q, got %q", x.want, s)
		}
	}
	if TagOfMark(good, 0x7f000002) != "bulk" || TagOfMark(good, 0xff000000) != "" {
		t.Error("reads marks wrongly")
	}
}
