package model_test

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/certs"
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
		"wildcard": {func(c *model.Config, _ *api.Policy) { c.Decryption.ExceptHosts = &[]string{"*.example.com"} }, "not a host name"},
		"address":  {func(c *model.Config, _ *api.Policy) { c.Decryption.ExceptAddresses = &[]string{"nobody"} }, "nobody"},
		"port":     {func(c *model.Config, _ *api.Policy) { c.Decryption.Ports = &[]string{"https"} }, "not a port"},
		"check needs no ips": {func(_ *model.Config, p *api.Policy) {
			p.Ips, p.Decrypt, p.Tls = nil, nil, model.Ptr(api.PolicyTlsCheck)
		}, ""},
		"both ways": {func(_ *model.Config, p *api.Policy) { p.Tls = model.Ptr(api.PolicyTlsCheck) }, "earlier way"},
		"servers": {func(_ *model.Config, p *api.Policy) {
			p.From, p.To, p.Decrypt, p.Tls = "outside", "inside", nil, model.Ptr(api.PolicyTlsOwnServers)
		}, ""},
		"servers after apps": {func(c *model.Config, p *api.Policy) {
			c.Policies = append(c.Policies, api.Policy{Name: "earlier", From: "outside", To: "inside", Action: api.PolicyActionDeny, Apps: &[]string{"web"}})
			p.From, p.To, p.Decrypt, p.Tls = "outside", "inside", nil, model.Ptr(api.PolicyTlsOwnServers)
		}, "before earlier"},
		"servers in the same zone": {func(_ *model.Config, p *api.Policy) {
			p.To, p.Decrypt, p.Tls = "inside", nil, model.Ptr(api.PolicyTlsOwnServers)
		}, "another zone"},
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

func TestReadsEarlierDecrypt(t *testing.T) {
	c := model.Config{Policies: []api.Policy{{Name: "a", Decrypt: model.Ptr(true)}, {Name: "b", Decrypt: model.Ptr(false)}}}
	model.Normalize(&c)
	if p := c.Policies[0]; p.Decrypt != nil || p.Tls == nil || *p.Tls != api.PolicyTlsOpen || c.Policies[1].Tls != nil {
		t.Errorf("got %+v", c.Policies)
	}
}

func TestOwnCertificate(t *testing.T) {
	b, err := certs.SelfSigned("me", []string{"www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(b), "-----BEGIN PRIVATE")
	chain, key := string(b[:i]), string(b[i:])
	line := func(s, by string) string { return strings.ReplaceAll(s, "\n", by) }
	other, _ := certs.SelfSigned("other", nil)
	for name, x := range map[string]struct {
		chain, key, want string
	}{
		"line breaks":    {chain, key, "Line breaks"},
		"without breaks": {line(chain, ""), line(key, " "), ""},
		"no key":         {chain, chain, "no private key"},
		"no certificate": {key, key, "no certificate"},
		"another key":    {chain, string(other[strings.Index(string(other), "-----BEGIN PRIVATE"):]), "do not belong together"},
	} {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		own := api.Certificate{Name: "mine", Domains: []string{}, Challenge: api.CertificateChallengeUpload, Chain: &x.chain, Key: &x.key}
		c.Certificates = &[]api.Certificate{own}
		if got := problems(c); x.want == "" && got != "" || !strings.Contains(got, x.want) {
			t.Errorf("%s: got %q, want %q", name, got, x.want)
		}
		if n := model.CertificateNames(own); x.want == "" && (len(n) != 1 || n[0] != "www.example.com") {
			t.Errorf("%s: names %v", name, n)
		}
	}
}
