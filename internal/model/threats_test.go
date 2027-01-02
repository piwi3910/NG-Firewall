package model_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestThreatBlocking(t *testing.T) {
	drop := api.AddressCatalogSpamhausDrop
	for want, change := range map[string]func(*model.Config, *api.ThreatBlocking){
		"":                                       func(*model.Config, *api.ThreatBlocking) {},
		"threatBlocking.zones: Choose the zones": func(_ *model.Config, t *api.ThreatBlocking) { t.Zones = nil },
		"threatBlocking.lists: Choose what to block":       func(_ *model.Config, t *api.ThreatBlocking) { t.Lists = nil },
		"threatBlocking.lists: There is no address object": func(_ *model.Config, t *api.ThreatBlocking) { t.Lists = &[]string{"x"} },
		"threatBlocking.exceptions: \"drop\" is both":      func(_ *model.Config, t *api.ThreatBlocking) { t.Exceptions = &[]string{"drop"} },
		"addresses.drop.url: Use either": func(c *model.Config, _ *api.ThreatBlocking) {
			c.Addresses[len(c.Addresses)-1].Url = model.Ptr("https://a.example")
		},
		"addresses.drop.catalog: There is no ready-made list \"nope\"": func(c *model.Config, _ *api.ThreatBlocking) {
			c.Addresses[len(c.Addresses)-1].Catalog = model.Ptr(api.AddressCatalog("nope"))
		},
		"addresses.drop.catalog: Only a feed": func(c *model.Config, _ *api.ThreatBlocking) { c.Addresses[len(c.Addresses)-1].Type = "dynamic" },
	} {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		c.Addresses = append(c.Addresses, api.Address{Name: "drop", Type: "feed", Catalog: &drop})
		x := &api.ThreatBlocking{Enabled: model.Ptr(true), Zones: &[]string{"outside"}, Lists: &[]string{"drop"}}
		change(&c, x)
		c.ThreatBlocking = x
		if got := problems(c); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}
