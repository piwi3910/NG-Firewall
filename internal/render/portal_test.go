package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func withPortal(change func(*model.Config)) model.Config {
	c := publishing()
	c.PublishedServices = nil
	c.Interfaces = []api.Interface{{Name: "lan0", Addresses: &[]string{"192.168.1.1/24"}}}
	c.Portal = &api.Portal{Enabled: model.Ptr(true), HostName: model.Ptr("example.com"), Certificate: model.Ptr("web"), From: &[]string{"outside"}, Port: model.Ptr(8443)}
	tls := api.PortalAppServerTlsNoVerify
	c.PortalApps = &[]api.PortalApp{
		{Name: "nas", Address: "nas.lan", ServerTls: &tls, Users: &[]string{"anna"}},
		{Name: "six", Address: "2001:db8::7", Users: &[]string{"anna"}},
		{Name: "pods", Address: "pods", Users: &[]string{"anna"}},
		{Name: "off", Address: "192.168.1.9", Disabled: model.Ptr(true)},
		{Name: "desk", Address: "192.168.1.8", Kind: model.Ptr(api.PortalAppKindVnc)},
	}
	change(&c)
	return model.Effective(c)
}

func TestPortalInHAProxy(t *testing.T) {
	c := withPortal(func(*model.Config) {})
	text := accepted(t, c)
	for _, want := range []string{
		"backend svc_portal:-\n", "http-request set-header X-Portal-Token %[var(txn.visitor)]", "server portal 127.0.0.1:28019 weight 1\n",
		"do-resolve(txn.to,firewall,ipv4) str(nas.lan)", "-m ip 0.0.0.0/8 127.0.0.0/8", " 192.168.1.1 }", "server server 0.0.0.0:0 ssl verify none",
		"server server [2001:db8::7]:80 ", "server server-10.1.0.4 10.1.0.4:80",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	for _, not := range []string{"192.168.1.9", "192.168.1.8"} {
		if strings.Contains(text, not) {
			t.Errorf("%q is there", not)
		}
	}
	r := Render(c, contents)
	if _, ok := r.Files[PortalFile]; !ok || strings.Contains(r.Ruleset(nil), "policy_portal") {
		t.Error("the service does not run, or a policy counts it")
	}
	c = withPortal(func(c *model.Config) { c.Portal.Enabled = nil })
	if r := Render(c, contents); r.Files[PortalFile].Content != "" || r.Files[ProxyFile].Content != "" {
		t.Error("something runs while the portal is off")
	}
}

func TestPortalNeverOpensTheFirewall(t *testing.T) {
	c := withPortal(func(*model.Config) {})
	r := Rendered{Files: map[string]File{}}
	proxy(&r, c, objects.Contents{"pods": {ipset.FromPrefix(prefix("192.168.1.0/30")), ipset.FromPrefix(prefix("127.0.0.0/30"))}})
	text := r.Files[ProxyFile].Content
	if strings.Contains(text, "192.168.1.1:80") || strings.Contains(text, "server-127.") || !strings.Contains(text, "192.168.1.2:80") {
		t.Error(text)
	}
}
