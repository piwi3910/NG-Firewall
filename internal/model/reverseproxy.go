package model

import (
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// A policy can write down how the firewall answers for a website, or name a
// reverse proxy that says it for several policies. withProxies puts those
// settings into the policies, so that nothing after it has to know the
// difference. What only a reverse proxy can have is found with WebsiteOf.

// SentTo is where p sends its traffic, with the settings of the reverse proxy
// that it names. One that does not exist leaves nothing.
func SentTo(c Config, p api.Policy) *api.SendTo {
	if p.SendTo == nil || Str(p.SendTo.ReverseProxy) == "" {
		return p.SendTo
	}
	for _, r := range List(c.ReverseProxies) {
		if r.Name == *p.SendTo.ReverseProxy {
			mode := api.SendToModeHttps
			if r.Mode != nil && *r.Mode != "" {
				mode = api.SendToMode(*r.Mode)
			}
			return &api.SendTo{ReverseProxy: p.SendTo.ReverseProxy, Pool: ptr(r.Pool), Mode: &mode, Certificate: r.Certificate, HostNames: r.HostNames, Path: r.Path, RedirectHttp: r.RedirectHttp}
		}
	}
	return &api.SendTo{}
}

func withProxies(c Config) Config {
	named := func(p api.Policy) bool { return p.SendTo != nil && Str(p.SendTo.ReverseProxy) != "" }
	if !slices.ContainsFunc(c.Policies, named) {
		return c
	}
	c.Policies = slices.Clone(c.Policies)
	for i, p := range c.Policies {
		c.Policies[i].SendTo = SentTo(c, p)
	}
	return c
}

// reverseProxies checks what no policy has to use yet. The rest is checked
// where a policy uses one, see published.
func (v *checker) reverseProxies(c Config, pools map[string]api.ServerPool) map[string]api.ReverseProxy {
	all := keys(v, "reverseProxies", List(c.ReverseProxies), func(r api.ReverseProxy) string { return r.Name }, nameRE, nameRule)
	clusters := byName(List(c.KubernetesClusters), func(k api.KubernetesCluster) string { return k.Name })
	certs := byName(List(c.Certificates), func(x api.Certificate) string { return x.Name })
	for _, r := range List(c.ReverseProxies) {
		p := func(f string) []string { return at("reverseProxies", r.Name, f) }
		if n := Str(r.Cluster); n != "" {
			ref(v, clusters, "Kubernetes cluster", n, p("cluster"))
			if r.Pool != "" && !Made(r.Pool) {
				v.add(p("pool"), "The servers come from the cluster. Remove the load balancer, or the cluster")
			}
			if Str(r.Path) != "" {
				v.add(p("path"), "The cluster decides about paths")
			}
			if r.Mode != nil && *r.Mode == api.ReverseProxyModeTlsPassthrough {
				v.add(p("mode"), "Ingresses need https or http, because they choose by path. For tls-passthrough, use a load balancer that follows the service")
			}
		} else if r.Pool == "" {
			v.add(p("pool"), "Choose the load balancer with the servers")
		} else {
			ref(v, pools, "load balancer", r.Pool, p("pool"))
		}
		if Bool(r.ClusterCertificates) && Str(r.Cluster) == "" {
			v.add(p("clusterCertificates"), "Choose the cluster that has the certificates")
		}
		if r.Mode != nil && *r.Mode != "" && !r.Mode.Valid() {
			v.add(p("mode"), "%q is not a mode", *r.Mode)
		} else if r.Mode == nil || *r.Mode == "" || *r.Mode == api.ReverseProxyModeHttps {
			found, _ := fitting(c, List(r.HostNames))
			// A cluster can have certificates of its own, so one to fall back on is enough.
			if Str(r.Cluster) == "" || !Bool(r.ClusterCertificates) || Str(r.Certificate) != "" || len(found) == 0 {
				v.certified(c, certs, Str(r.Certificate), List(r.Certificates), List(r.HostNames), p("certificate"))
			}
		}
		v.website(c, r, pools)
	}
	return all
}

// proxied puts the settings of a reverse proxy into p for its checks. What is
// wrong with those shows where they are. ok is false when there are none.
func (v *checker) proxied(c Config, p api.Policy, proxies map[string]api.ReverseProxy, where func(...string) []string) (api.Policy, func(...string) []string, bool) {
	if p.SendTo == nil || Str(p.SendTo.ReverseProxy) == "" {
		return p, where, true
	}
	name := *p.SendTo.ReverseProxy
	s := *p.SendTo
	s.ReverseProxy = nil
	if Str(s.Address) != "" || Str(s.Port) != "" || Str(s.Pool) != "" || s.Mode != nil && *s.Mode != "" || Str(s.Certificate) != "" || len(List(s.HostNames)) > 0 || Str(s.Path) != "" || Bool(s.RedirectHttp) {
		v.add(where("sendTo", "reverseProxy"), "The reverse proxy has its own servers and settings. Remove what else the policy says about them, or the reverse proxy")
		return p, where, false
	}
	if _, ok := proxies[name]; !ok {
		ref(v, proxies, "reverse proxy", name, where("sendTo", "reverseProxy"))
		return p, where, false
	}
	p.SendTo = SentTo(c, p)
	return p, func(f ...string) []string {
		if len(f) > 1 && f[0] == "sendTo" {
			return append(at("reverseProxies", name), f[1:]...)
		}
		return where(f...)
	}, Str(p.SendTo.Pool) != ""
}

// certified checks the choice of a certificate for hosts. Without one, those that
// fit are found by themselves.
func (v *checker) certified(c Config, certs map[string]api.Certificate, name string, more, hosts []string, path []string) {
	switch {
	case name != "":
		ref(v, certs, "certificate", name, path)
	case len(more) > 0:
	case len(hosts) == 0:
		v.add(path, "Choose a certificate, or enter the host names to find it by")
	default:
		if _, missing := fitting(c, hosts); len(missing) > 0 {
			v.add(path, "There is no certificate for %s. Add one, or choose one", strings.Join(missing, ", "))
		}
	}
}
