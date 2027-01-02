package model_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func withFileTypes() model.Config {
	c := engine.FirstConfig([]string{"a0", "b0"})
	c.FileTypes = &[]api.FileType{{Name: "designs", Extensions: &[]string{"dwg", "tar.gz"}}, {Name: "risky", Members: &[]string{"designs", "executables"}}}
	c.Policies = append(c.Policies, api.Policy{Name: "p", From: "inside", To: "outside", Action: api.PolicyActionAllow, BlockFileTypes: &[]string{"risky"}})
	return c
}

func TestFileTypes(t *testing.T) {
	open, own := api.PolicyTlsOpen, api.PolicyTlsOwnServers
	for want, change := range map[string]func(c *model.Config, p *api.Policy){
		"": func(c *model.Config, p *api.Policy) {
			c.Decryption, p.Tls = &api.Decryption{Enabled: model.Ptr(true)}, &open
			c.Antivirus = &api.Antivirus{ExceptFileTypes: &[]string{"video", "designs"}}
			c.Proxy = &api.ProxyServer{Enabled: model.Ptr(true), From: &[]string{"inside"}, BlockFileTypes: &[]string{"risky"}, BlockApps: &[]string{"youtube"}}
		},
		"fileTypes.risky.members: risky cannot belong":     func(c *model.Config, _ *api.Policy) { (*c.FileTypes)[0].Members = &[]string{"risky"} },
		"fileTypes.risky.members: There is no file type":   func(c *model.Config, _ *api.Policy) { (*c.FileTypes)[1].Members = &[]string{"x"} },
		"fileTypes.designs.extensions: Add at least":       func(c *model.Config, _ *api.Policy) { (*c.FileTypes)[0].Extensions = nil },
		"fileTypes.designs.extensions: \".exe\" is not a":  func(c *model.Config, _ *api.Policy) { (*c.FileTypes)[0].Extensions = &[]string{".exe"} },
		"fileTypes.designs.extensions: \"exe\" is listed":  func(c *model.Config, _ *api.Policy) { (*c.FileTypes)[0].Extensions = &[]string{"exe", "exe"} },
		"policies.p.blockFileTypes: There is no file type": func(_ *model.Config, p *api.Policy) { p.BlockFileTypes = &[]string{"x"} },
		"policies.p.blockFileTypes: Only files in traffic": func(_ *model.Config, p *api.Policy) { p.Action = api.PolicyActionDeny },
		"policies.p.blockFileTypes: Files to the firewall": func(_ *model.Config, p *api.Policy) { p.To = model.Firewall },
		"policies.p.blockFileTypes: For your own servers":  func(_ *model.Config, p *api.Policy) { p.Tls = &own },
		"antivirus.exceptFileTypes: There is no file type": func(c *model.Config, _ *api.Policy) { c.Antivirus = &api.Antivirus{ExceptFileTypes: &[]string{"x"}} },
		"proxy.blockFileTypes: There is no file type":      func(c *model.Config, _ *api.Policy) { c.Proxy = &api.ProxyServer{BlockFileTypes: &[]string{"x"}} },
		"proxy.webFilter: There is no web filter":          func(c *model.Config, _ *api.Policy) { c.Proxy = &api.ProxyServer{WebFilter: model.Ptr("x")} },
		"proxy.blockApps: There is no app":                 func(c *model.Config, _ *api.Policy) { c.Proxy = &api.ProxyServer{BlockApps: &[]string{"x"}} },
	} {
		c := withFileTypes()
		change(&c, &c.Policies[len(c.Policies)-1])
		if got := problems(c); want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

func TestKnownFileTypes(t *testing.T) {
	var c model.Config
	names := map[string]bool{}
	for _, k := range model.KnownFileTypes() {
		names[k.Name] = true
	}
	for _, k := range model.KnownFileTypes() {
		for _, m := range model.List(k.Members) {
			if !names[m] {
				t.Errorf("%s has %s, which is not there", k.Name, m)
			}
		}
		if l := model.Extensions(c, []string{k.Name}); len(l) == 0 {
			t.Errorf("%s has no extensions", k.Name)
		}
	}
	own := withFileTypes()
	if l := model.Extensions(own, []string{"risky"}); !slices.Contains(l, "dwg") || !slices.Contains(l, "msi") || slices.Contains(l, "pdf") {
		t.Errorf("got %v", l)
	}
	// One of your own takes the place of the one we have, also in our groups.
	*own.FileTypes = append(*own.FileTypes, api.FileType{Name: "windows-programs", Extensions: &[]string{"only"}})
	if l := model.Extensions(own, []string{"executables"}); !slices.Contains(l, "only") || slices.Contains(l, "msi") {
		t.Errorf("got %v", l)
	}
}

func TestRenamedFileType(t *testing.T) {
	c := withFileTypes()
	c.Proxy = &api.ProxyServer{BlockFileTypes: &[]string{"designs"}}
	c, err := model.ReplaceEntry(c, "", "fileTypes", "designs", "pdf")
	if err != nil {
		t.Fatal(err)
	}
	if got := *c.Proxy.BlockFileTypes; len(got) != 1 || got[0] != "pdf" {
		t.Errorf("got %v", got)
	}
}
