package model_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestGuests(t *testing.T) {
	c := engine.FirstConfig([]string{"a0", "b0"})
	c.Certificates = &[]api.Certificate{{Name: "page", Domains: []string{"*.example.com", "guest.example.com"}}, {Name: "wild", Domains: []string{"*.example.com"}}}
	(*c.Certificates)[0].Challenge, (*c.Certificates)[1].Challenge = "dns", "dns"
	c.Users = append(c.Users, api.User{Name: "ann"})
	c.GuestAccess = &api.GuestAccess{
		Enabled: model.Ptr(true), Zones: &[]string{"inside"}, Methods: &[]api.GuestAccessMethods{"terms", "user"},
		Users: &[]string{"ann"}, Certificate: model.Ptr("page"), Terms: &[]string{"Be kind."}, Destination: model.Ptr("https://example.com/a"),
	}
	about := func(c model.Config) (out []string) {
		for _, p := range model.Validate(c) {
			if len(p.Path) > 0 && p.Path[0] == "guestAccess" {
				out = append(out, p.Path[1])
			}
		}
		return out
	}
	if p := about(c); len(p) > 0 {
		t.Fatal(p, model.Validate(c))
	}
	if n := model.GuestName(c); n != "guest.example.com" {
		t.Error(n)
	}
	inside := func(c *model.Config, f func(i *api.Interface)) {
		for n := range c.Interfaces {
			if slices.Contains(model.GuestInterfaces(*c), c.Interfaces[n].Name) {
				f(&c.Interfaces[n])
			}
		}
	}
	blocks := func(c *model.Config, b ...api.GuestBlock) { c.GuestAccess.Page = &api.GuestPage{Blocks: &b} }
	for want, change := range map[string]func(c *model.Config){
		"zones 1": func(c *model.Config) { c.GuestAccess.Zones = nil },
		"zones 2": func(c *model.Config) { c.GuestAccess.Zones = &[]string{"nowhere"} },
		"zones 3": func(c *model.Config) { inside(c, func(i *api.Interface) { i.Addresses = nil }) },
		"zones 4": func(c *model.Config) {
			for n := range c.Zones {
				c.Zones[n].Access = &[]api.ZoneAccess{"https"}
			}
		},
		"methods 1":     func(c *model.Config) { c.GuestAccess.Methods = nil },
		"methods 2":     func(c *model.Config) { c.GuestAccess.Methods = &[]api.GuestAccessMethods{"magic"} },
		"users 1":       func(c *model.Config) { c.GuestAccess.Users = nil },
		"users 2":       func(c *model.Config) { c.GuestAccess.Users = &[]string{"bob"} },
		"hours":         func(c *model.Config) { c.GuestAccess.Hours = model.Ptr(0) },
		"destination":   func(c *model.Config) { c.GuestAccess.Destination = model.Ptr("javascript:alert(1)") },
		"certificate 1": func(c *model.Config) { c.GuestAccess.Certificate = nil },
		"certificate 2": func(c *model.Config) { c.GuestAccess.Certificate = model.Ptr("wild") },
		"certificate 3": func(c *model.Config) { c.GuestAccess.Certificate = model.Ptr("none") },
		"allow":         func(c *model.Config) { c.GuestAccess.Allow = &[]string{"none"} },
		"devices":       func(c *model.Config) { c.GuestAccess.Devices = &[]string{"none"} },
		"page a":        func(c *model.Config) { c.GuestAccess.Page = &api.GuestPage{Background: model.Ptr("red")} },
		"page b":        func(c *model.Config) { c.GuestAccess.Page = &api.GuestPage{BackgroundImage: model.Ptr("../x.png")} },
		"page c":        func(c *model.Config) { c.GuestAccess.Page = &api.GuestPage{CardWidth: model.Ptr(1)} },
		"page d":        func(c *model.Config) { blocks(c, api.GuestBlock{Name: "a", Type: "script"}) },
		"page e": func(c *model.Config) {
			blocks(c, api.GuestBlock{Name: "a", Type: "link", Url: model.Ptr("javascript:x")})
		},
		"page f": func(c *model.Config) {
			blocks(c, api.GuestBlock{Name: "a", Type: "user"}, api.GuestBlock{Name: "b", Type: "user"})
		},
		"page g": func(c *model.Config) {
			blocks(c, api.GuestBlock{Name: "a", Type: "text"}, api.GuestBlock{Name: "a", Type: "text"})
		},
		"page h": func(c *model.Config) { blocks(c, api.GuestBlock{Name: "a", Type: "text", Color: model.Ptr("red")}) },
		"title":  func(c *model.Config) { c.GuestAccess.Title = model.Ptr(strings.Repeat("a", 61)) },
	} {
		c := model.Clone(c)
		change(&c)
		if p := about(c); !slices.Contains(p, strings.Fields(want)[0]) {
			t.Errorf("%s: %v", want, p)
		}
	}
	// What is off only needs names that exist.
	c.GuestAccess = &api.GuestAccess{Zones: &[]string{"inside"}}
	if p := about(c); len(p) > 0 || model.GuestInterfaces(c) != nil {
		t.Error(p)
	}
}

// The firewall must accept its own designs.
func TestGuestTemplates(t *testing.T) {
	for _, name := range []api.GuestPageTemplate{"kuvryn-guard", "minimal", "hospitality", "event"} {
		c := engine.FirstConfig([]string{"a0", "b0"})
		g := api.GuestAccess{Methods: &[]api.GuestAccessMethods{"terms", "voucher", "user"}, Page: &api.GuestPage{Template: &name}}
		p := model.GuestPage(g)
		if len(*p.Blocks) < 5 || p.Background == nil || p.Corners == nil {
			t.Error(name, p)
		}
		c.GuestAccess = &api.GuestAccess{Page: &p}
		for _, x := range model.Validate(c) {
			t.Error(name, x)
		}
	}
}
