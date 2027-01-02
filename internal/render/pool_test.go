package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func pooled(mode, host string, port int, pool api.ServerPool) api.PublishedService {
	s := api.PublishedService{Name: pool.Name, From: []string{"outside"}, Mode: api.PublishedServiceMode(mode), Port: port}
	if mode == "https" || mode == "tls" {
		s.Certificate = model.Ptr("web")
	}
	if host != "" {
		s.HostNames = &[]string{host}
	}
	if pool.Servers == nil {
		pool.Servers = []api.PublishedServer{{Name: "one", Address: "10.0.0.1", Port: 80}, {Name: "two", Address: "10.0.0.2", Port: 80}}
	}
	return model.WithPool(s, pool)
}

func TestEverySettingOfAPoolIsAcceptedByHAProxy(t *testing.T) {
	c := publishing()
	authority, _, err := model.NewAuthority("test", nil)
	if err != nil {
		t.Fatal(err)
	}
	verify, v2 := api.ServerPoolServerTlsVerify, api.ServerPoolProxyProtocolV2
	services := []api.PublishedService{
		pooled("https", "a.example.com", 443, api.ServerPool{Name: "full", Balance: model.Ptr(api.ServerPoolBalanceParameter), BalanceBy: model.Ptr("user"),
			Persistence: model.Ptr(api.ServerPoolPersistenceCookie), PersistenceName: model.Ptr("node"), PersistenceMinutes: model.Ptr(20),
			HealthPath: model.Ptr("/ok"), HealthMethod: model.Ptr(api.ServerPoolHealthMethodOPTIONS), HealthHost: model.Ptr("check.example.com"), HealthStatus: model.Ptr("200-299,401"), HealthText: model.Ptr(`all "good" $HOME \ #1`),
			HealthPort: model.Ptr(8081), HealthTimeout: model.Ptr(2), HealthFall: model.Ptr(4), HealthRise: model.Ptr(1), PassiveChecks: model.Ptr(true), AgentPort: model.Ptr(9999), CloseWhenDown: model.Ptr(true), AllBackups: model.Ptr(true),
			SlowStart: model.Ptr(30), ConnectTimeout: model.Ptr(3), ResponseTimeout: model.Ptr(90), IdleTimeout: model.Ptr(600), QueueTimeout: model.Ptr(20), Retries: model.Ptr(2), RetryRequests: model.Ptr(true),
			ServerTls: &verify, ServerName: model.Ptr("inside.example.com"), ServerAuthority: &authority, ClientCertificate: model.Ptr("web"), Http2: model.Ptr(true), ProxyProtocol: &v2, ErrorPage: model.Ptr("<h1>Back \"soon\" $1 %[src]</h1>\n"),
			Servers: []api.PublishedServer{{Name: "one", Address: "10.0.0.1", Port: 80, MaxConnections: model.Ptr(50)}, {Name: "old", Address: "10.0.0.2", Port: 80, Draining: model.Ptr(true)}}}),
		pooled("https", "b.example.com", 443, api.ServerPool{Name: "names", Sticky: model.Ptr(true), Http2: model.Ptr(true), Servers: []api.PublishedServer{{Name: "pod", Address: "pods.example.com", Port: 80, Instances: model.Ptr(5), MaxConnections: model.Ptr(9)}}}),
		pooled("https", "c.example.com", 443, api.ServerPool{Name: "app", Persistence: model.Ptr(api.ServerPoolPersistenceApplicationCookie), PersistenceName: model.Ptr("JSESSIONID"), Balance: model.Ptr(api.ServerPoolBalancePath)}),
		pooled("https", "d.example.com", 443, api.ServerPool{Name: "header", Persistence: model.Ptr(api.ServerPoolPersistenceHeader), PersistenceName: model.Ptr("X-Session"), Balance: model.Ptr(api.ServerPoolBalanceHeader), BalanceBy: model.Ptr("X-User")}),
		pooled("tcp", "", 3389, api.ServerPool{Name: "desktops", Persistence: model.Ptr(api.ServerPoolPersistenceSource), Balance: model.Ptr(api.ServerPoolBalanceRandom), IdleTimeout: model.Ptr(7200)}),
		pooled("tcp", "", 6000, api.ServerPool{Name: "first", Balance: model.Ptr(api.ServerPoolBalanceFirst), HealthType: model.Ptr(api.ServerPoolHealthTypeHttp), HealthPath: model.Ptr("/"), PassiveChecks: model.Ptr(true)}),
	}
	for i, k := range []api.ServerPoolHealthType{"tcp", "tls", "smtp", "mysql", "postgresql", "redis", "ldap", "none"} {
		pool := api.ServerPool{Name: "check-" + string(k), HealthType: model.Ptr(k), ProxyProtocol: &v2}
		if k == "postgresql" {
			pool.HealthUser = model.Ptr("check")
		}
		services = append(services, pooled("tcp", "", 7000+i, pool))
	}
	c.PublishedServices = &services
	text := accepted(t, c)
	for _, want := range []string{
		"server old 10.0.0.2:80 check", "weight 0", "server-template pod- 1-5 pods.example.com:80", "localpeer firewall", "peer firewall 127.0.0.1:28069",
		`http-check expect string "all \"good\" \$HOME \\ #1"`, "stick match req.cook(JSESSIONID)", "send-proxy-v2 weight 1\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	// Without a table there is nothing to remember, and no port for it.
	c.PublishedServices = &[]api.PublishedService{pooled("http", "", 80, api.ServerPool{Name: "plain", Sticky: model.Ptr(true)})}
	if text := accepted(t, c); strings.Contains(text, "peer") {
		t.Error("the proxy opens a port for nothing")
	}
}

func TestEntryOfAServer(t *testing.T) {
	servers := []api.PublishedServer{{Name: "web"}, {Name: "web-2"}, {Name: "pods"}}
	for name, want := range map[string]string{"web": "web", "web-2": "web-2", "web-2-10.0.0.1": "web-2", "web-10.0.0.1": "web", "pods-3": "pods", "pods-2001:db8::1": "pods", "webby": "", "other": ""} {
		if got := EntryOf(servers, name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
