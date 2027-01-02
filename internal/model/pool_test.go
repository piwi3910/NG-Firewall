package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestSettingsOfAPool(t *testing.T) {
	try := func(mode api.SendToMode, change func(p *api.ServerPool)) string {
		c := network()
		c.System.Hostname, c.Zones[1].Access = "fw", &[]api.ZoneAccess{"https"}
		pool := api.ServerPool{Name: "web", Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}}}
		change(&pool)
		c.ServerPools = &[]api.ServerPool{pool}
		c.Services = append(c.Services, api.Service{Name: "site", Protocol: "tcp", Ports: &[]string{"8099"}})
		c.Policies = append(c.Policies, api.Policy{Name: "web", From: "outside", Action: api.PolicyActionAllow, Services: &[]string{"site"}, SendTo: &api.SendTo{Pool: ptr("web"), Mode: &mode}})
		var out []string
		for _, p := range Validate(c) {
			out = append(out, strings.Join(p.Path, " ")+": "+p.Message)
		}
		return strings.Join(out, "\n")
	}
	for name, x := range map[string]struct {
		mode   api.SendToMode
		change func(p *api.ServerPool)
		want   string
	}{
		"fine": {"http", func(p *api.ServerPool) {
			p.Persistence, p.HealthText, p.HealthPath = ptr(api.ServerPoolPersistenceCookie), ptr("ok"), ptr("/")
		}, ""},
		"tcp with source": {"tcp", func(p *api.ServerPool) { p.Persistence = ptr(api.ServerPoolPersistenceSource) }, ""},
		"tcp checked by http": {"tcp", func(p *api.ServerPool) {
			p.HealthType, p.HealthPath = ptr(api.ServerPoolHealthTypeHttp), ptr("/health")
		}, ""},
		"tcp with cookie": {"tcp", func(p *api.ServerPool) { p.Persistence = ptr(api.ServerPoolPersistenceCookie) }, "serverPools web persistence: Only https"},
		"tcp by path":     {"tcp", func(p *api.ServerPool) { p.Balance = ptr(api.ServerPoolBalancePath) }, "serverPools web balance: Only https"},
		"no name":         {"http", func(p *api.ServerPool) { p.Balance = ptr(api.ServerPoolBalanceHeader) }, "balanceBy: Enter the name"},
		"first":           {"http", func(p *api.ServerPool) { p.Balance = ptr(api.ServerPoolBalanceFirst) }, "balance: The algorithm first"},
		"both":            {"http", func(p *api.ServerPool) { p.Sticky, p.Persistence = ptr(true), ptr(api.ServerPoolPersistenceSource) }, "persistence: Sticky"},
		"line break":      {"http", func(p *api.ServerPool) { p.HealthPath, p.HealthText = ptr("/"), ptr("a\nb") }, "healthText: Use up to"},
		"status":          {"http", func(p *api.ServerPool) { p.HealthPath, p.HealthStatus = ptr("/"), ptr("400-200") }, "healthStatus: "},
		"authority":       {"http", func(p *api.ServerPool) { p.ServerTls, p.ServerAuthority = ptr(api.ServerPoolServerTlsVerify), ptr("x") }, "serverAuthority: enter"},
		"no encryption":   {"http", func(p *api.ServerPool) { p.ServerName = ptr("a.example.com") }, "serverName: This needs encryption"},
		"certificate": {"http", func(p *api.ServerPool) {
			p.ServerTls, p.ClientCertificate = ptr(api.ServerPoolServerTlsVerify), ptr("no")
		}, `clientCertificate: There is no certificate`},
		"instances":        {"http", func(p *api.ServerPool) { p.Servers[0].Instances = ptr(3) }, "servers a instances: Only a host name"},
		"postgresql":       {"tcp", func(p *api.ServerPool) { p.HealthType = ptr(api.ServerPoolHealthTypePostgresql) }, "healthUser: PostgreSQL"},
		"nothing to check": {"tcp", func(p *api.ServerPool) { p.HealthType, p.PassiveChecks = ptr(api.ServerPoolHealthTypeNone), ptr(true) }, "passiveChecks: This needs"},
	} {
		if got := try(x.mode, x.change); x.want == "" && got != "" || !strings.Contains(got, x.want) {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
}
