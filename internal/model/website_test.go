package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// What a reverse proxy cannot do must be said before a commit, at the setting.
func TestWebsiteChecks(t *testing.T) {
	passthrough, http := api.ReverseProxyModeTlsPassthrough, api.ReverseProxyModeHttp
	required := api.ProxyTlsClientCertificatesRequired
	redirect, regex := api.ProxyRouteActionRedirect, api.ProxyRouteMatchRegex
	route := func(r api.ProxyRoute) func(*api.ReverseProxy) {
		r.Name = "r"
		return func(x *api.ReverseProxy) { x.Routes = &[]api.ProxyRoute{r} }
	}
	for name, x := range map[string]struct {
		change func(*api.ReverseProxy)
		at     string
	}{
		"fine":                      {func(*api.ReverseProxy) {}, ""},
		"fine route":                {route(api.ProxyRoute{Path: ptr("/api"), Pool: ptr("web"), Rewrite: ptr("/")}), ""},
		"no certificate fits":       {func(r *api.ReverseProxy) { r.HostNames = &[]string{"www.example.org"} }, "certificate"},
		"unknown certificate":       {func(r *api.ReverseProxy) { r.Certificates = &[]string{"gone"} }, "certificates"},
		"routes without decryption": {func(r *api.ReverseProxy) { route(api.ProxyRoute{Path: ptr("/a")})(r); r.Mode = &passthrough }, "routes"},
		"http3 without encryption":  {func(r *api.ReverseProxy) { r.Mode, r.Http3 = &http, ptr(true) }, "http3"},
		"nobody signs":              {func(r *api.ReverseProxy) { r.Tls = &api.ProxyTls{ClientCertificates: &required} }, "tls clientAuthorities"},
		"public authority": {func(r *api.ReverseProxy) {
			r.Tls = &api.ProxyTls{ClientCertificates: &required, ClientAuthorities: &[]string{"public"}}
		}, "tls clientAuthorities"},
		"preload": {func(r *api.ReverseProxy) { r.Tls = &api.ProxyTls{HstsDays: ptr(30), HstsPreload: ptr(true)} }, "tls hstsPreload"},
		"header of the proxy": {func(r *api.ReverseProxy) {
			r.RequestHeaders = &[]api.ProxyHeader{{Name: "X-Forwarded-For", Value: ptr("1")}}
		}, "requestHeaders X-Forwarded-For name"},
		"line break":     {func(r *api.ReverseProxy) { r.ResponseHeaders = &[]api.ProxyHeader{{Name: "X-A", Value: ptr("a\nb")}} }, "responseHeaders X-A value"},
		"unknown holder": {func(r *api.ReverseProxy) { r.ResponseHeaders = &[]api.ProxyHeader{{Name: "X-A", Value: ptr("{user}")}} }, "responseHeaders X-A value"},
		"anybody claims": {func(r *api.ReverseProxy) {
			r.VisitorAddress = &api.ProxyVisitorAddress{From: ptr(api.ProxyVisitorAddressFromXForwardedFor)}
		}, "visitorAddress trusted"},
		"shared cache": {func(r *api.ReverseProxy) {
			r.CacheMegabytes, r.Accounts = ptr(5), &[]api.ProxyAccount{{Name: "a", Password: "b"}}
		}, "cacheMegabytes"},
		"rewrite without a path": {route(api.ProxyRoute{Rewrite: ptr("/")}), "routes r path"},
		"bad escape":             {route(api.ProxyRoute{Path: ptr("^/a$"), Match: &regex, Rewrite: ptr("/100%")}), "routes r rewrite"},
		"bad expression":         {route(api.ProxyRoute{Path: ptr("^/(a$"), Match: &regex}), "routes r path"},
		"script as an address":   {route(api.ProxyRoute{Action: &redirect, Location: ptr("javascript:alert(1)")}), "routes r location"},
		"strange host":           {route(api.ProxyRoute{HostNames: &[]string{"a.example.org"}}), "routes r hostNames"},
		"unknown load balancer":  {route(api.ProxyRoute{Pool: ptr("gone")}), "routes r pool"},
	} {
		c := network()
		c.Certificates = &[]api.Certificate{{Name: "shop", Domains: []string{"shop.example.com"}, Challenge: "self-signed"}}
		c.Authorities = &[]api.CertificateAuthority{{Name: "public", Type: "acme"}}
		c.ServerPools = &[]api.ServerPool{{Name: "web", Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}}}}
		r := api.ReverseProxy{Name: "shop", Pool: "web", HostNames: &[]string{"shop.example.com"}}
		x.change(&r)
		c.ReverseProxies = &[]api.ReverseProxy{r}
		c.Policies = []api.Policy{{Name: "in", From: "outside", Action: "allow", Services: &[]string{"https"}, SendTo: &api.SendTo{ReverseProxy: ptr("shop")}}}
		var said []string
		for _, p := range Validate(c) {
			if p.Path[0] == "reverseProxies" {
				said = append(said, strings.Join(p.Path[min(2, len(p.Path)):], " "))
				if len(p.Path) < 3 {
					t.Logf("%s: %+v", name, p)
				}
			} else if x.at == "" && strings.Contains(p.Message, "shop") {
				t.Errorf("%s: %+v", name, p)
			}
		}
		if x.at == "" && len(said) > 0 || x.at != "" && !slices.Contains(said, x.at) {
			t.Errorf("%s: problems at %q, want %q", name, said, x.at)
		}
	}
}
