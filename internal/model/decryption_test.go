package model_test

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func TestDecryptionChecks(t *testing.T) {
	detect := api.IpsModeDetect
	for name, x := range map[string]struct {
		change func(*model.Config, *api.Policy)
		want   string // empty when it is valid
	}{
		"valid":       {func(c *model.Config, _ *api.Policy) { c.Decryption.ExceptHosts = &[]string{"example.com"} }, ""},
		"no ips":      {func(_ *model.Config, p *api.Policy) { p.Ips = nil }, "nothing else reads"},
		"denied":      {func(_ *model.Config, p *api.Policy) { p.Action = api.PolicyActionDeny }, "allowed can be decrypted"},
		"to firewall": {func(_ *model.Config, p *api.Policy) { p.To = model.Firewall }, "firewall itself cannot be decrypted"},
		"vrf": {func(c *model.Config, _ *api.Policy) {
			c.Vrfs = &[]api.Vrf{{Name: "red", Interfaces: []string{"eth1"}}}
		}, "in a VRF cannot be decrypted"},
		"wildcard":     {func(c *model.Config, _ *api.Policy) { c.Decryption.ExceptHosts = &[]string{"*.example.com"} }, "not a host name"},
		"address":      {func(c *model.Config, _ *api.Policy) { c.Decryption.ExceptAddresses = &[]string{"nobody"} }, "nobody"},
		"port":         {func(c *model.Config, _ *api.Policy) { c.Decryption.Ports = &[]string{"https"} }, "not a port"},
		"port overlap": {func(c *model.Config, _ *api.Policy) { c.Decryption.Ports = &[]string{"443", "400-500"} }, "listed twice"},
	} {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		c.Ips = &api.Ips{Enabled: model.Ptr(true)}
		c.Decryption = &api.Decryption{Enabled: model.Ptr(true)}
		p := api.Policy{Name: "open", From: "inside", To: "outside", Action: api.PolicyActionAllow, Ips: &detect, Decrypt: model.Ptr(true)}
		x.change(&c, &p)
		c.Policies = append(c.Policies, p)
		if got := problems(c); x.want == "" && got != "" || !strings.Contains(got, x.want) {
			t.Errorf("%s: got %q, want %q", name, got, x.want)
		}
	}
}
