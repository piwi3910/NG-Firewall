package render

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

func TestDnsFilter(t *testing.T) {
	c := home()
	c.Services = []api.Service{{Name: "names", Protocol: api.ServiceProtocolUdp, Ports: &[]string{"50-60"}}, {Name: "web", Protocol: api.ServiceProtocolTcp, Ports: &[]string{"443"}}}
	c.Policies = []api.Policy{
		{Name: "no-names", From: "in", To: model.Firewall, Services: &[]string{"names"}, Action: api.PolicyActionDeny},
		{Name: "web", From: "in", To: model.Firewall, Services: &[]string{"web"}, Action: api.PolicyActionAllow},
	}
	file := func() string {
		r := Rendered{Files: map[string]File{}}
		dnsFilter(&r, c, objects.Contents{})
		return r.Files[DnsEngineFile].Content
	}
	rules := func() string { return Ruleset(c, objects.Contents{}, nil) }
	if off := rules(); strings.Contains(off, "5300") || strings.Contains(off, "dns_filter") || file() != "" {
		t.Error("something of the filter is there while it is off")
	}
	c.DnsFilter = &api.DnsFilter{Enabled: model.Ptr(true)}
	on := rules()
	contains(t, on, "set dns_filter { type inet_service; }",
		`iifname { "lan" } fib daddr type local meta l4proto { tcp, udp } th dport @dns_filter redirect to :5300`,
		`iifname { "lan" } ct status dnat meta l4proto { tcp, udp } th dport 5300 ct original proto-dst 53 accept`,
		"udp dport { 50-60 } ", "udp dport 5300 ct original proto-dst 53 ")
	if strings.Contains(on, "tcp dport 5300 ct original") {
		t.Error("a policy about other ports decides about names")
	}
	contains(t, file(), `metrics_listen = "127.0.0.1:5301"`)
	c.DnsFilter.Intercept = model.Ptr(true)
	contains(t, rules(), `iifname { "lan" } fib daddr type != local meta l4proto { tcp, udp } th dport 53 redirect to :53`)
}
