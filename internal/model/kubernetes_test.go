package model

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// withHome is a firewall that publishes what the cluster home has in the zone servers.
func withHome() Config {
	c := network()
	c.KubernetesClusters = &[]api.KubernetesCluster{{Name: "home", Zone: "servers"}}
	c.Certificates = &[]api.Certificate{{Name: "any", Challenge: "dns", Domains: []string{"*.example.com"}}}
	c.ServerPools = &[]api.ServerPool{{Name: "web", Servers: []api.PublishedServer{}, Kubernetes: &api.KubernetesBackend{Cluster: ptr("home"), Namespace: ptr("shop"), Service: ptr("web"), Port: ptr("http")}}}
	c.ReverseProxies = &[]api.ReverseProxy{
		{Name: "apps", Cluster: ptr("home"), Certificate: ptr("any"), HostNames: &[]string{"*.example.com"}, ClusterCertificates: ptr(true)},
		{Name: "own", Pool: "web", Certificate: ptr("any"), HostNames: &[]string{"own.example.com"}},
	}
	c.Policies = []api.Policy{
		{Name: "portal", From: "outside", Action: "allow", Services: &[]string{"https"}, SendTo: &api.SendTo{ReverseProxy: ptr("apps")}, WebFirewall: &api.PolicyWebFirewall{Mode: ptr(api.WebFirewallModeBlock)}},
		{Name: "own", From: "outside", Action: "allow", Services: &[]string{"https"}, SendTo: &api.SendTo{ReverseProxy: ptr("own")}},
	}
	return c
}

func homeContents() api.KubernetesContents {
	ends := []api.KubernetesEndpoint{{Address: "10.42.0.5", Port: 8080, Node: ptr("192.168.1.11")}, {Address: "10.42.0.6", Port: 8080, Node: ptr("192.168.1.11")}, {Address: "10.42.1.5", Port: 8080, Node: ptr("192.168.1.12")}}
	route := func(name, host, path, service string) api.KubernetesRoute {
		return api.KubernetesRoute{Kind: "Ingress", Namespace: "shop", Name: name, Host: &host, Path: path, Service: service, Port: ptr("80")}
	}
	return api.KubernetesContents{
		Services: []api.KubernetesService{
			{Namespace: "shop", Name: "web", Ports: []api.KubernetesPort{{Name: ptr("http"), Port: 80, NodePort: ptr(30080), Endpoints: &ends}, {Name: ptr("admin"), Port: 81}}},
			{Namespace: "shop", Name: "lb", Addresses: &[]string{"192.168.1.200"}, Ports: []api.KubernetesPort{{Port: 80, Endpoints: &ends}}},
			{Namespace: "shop", Name: "evil", Ports: []api.KubernetesPort{{Port: 80, NodePort: ptr(443), Endpoints: &[]api.KubernetesEndpoint{{Address: "127.0.0.1", Port: 80, Node: ptr("192.168.1.1")}, {Address: "10.0.0.9", Port: 80, Node: ptr("10.0.0.9")}}}}},
		},
		Routes: &[]api.KubernetesRoute{
			route("a", "Shop.example.com", "/", "web"), route("a", "shop.example.com", "/api", "lb"),
			route("b", "shop.example.com", "/", "lb"), route("c", "own.example.com", "/", "web"),
			route("d", "shop.other.com", "/", "web"), route("e", "x\n.example.com", "/", "web"), route("f", "f.example.com", "/a b", "web"),
			route("g", "g.example.com", "/", "gone"), route("h", "h.example.com", "/", "evil"),
		},
	}
}

func addressesOf(l []api.PublishedServer) string {
	var out []string
	for _, s := range l {
		out = append(out, s.Address+"#"+strconv.Itoa(s.Port))
	}
	return strings.Join(out, " ")
}

func TestServersOfAService(t *testing.T) {
	c, in := withHome(), homeContents()
	k := (*c.KubernetesClusters)[0]
	for _, x := range []struct {
		service, port, reach, want string
		left                       int
	}{
		{"web", "http", "", "192.168.1.11#30080 192.168.1.12#30080", 0},
		{"web", "80", "pod", "10.42.0.5#8080 10.42.0.6#8080 10.42.1.5#8080", 0},
		{"web", "", "", "", 0}, // two ports, so which one?
		{"web", "admin", "", "", 0},
		{"lb", "", "", "192.168.1.200#80", 0},
		{"evil", "", "", "", 2},
		{"evil", "", "pod", "", 2},
		{"gone", "", "", "", 0},
	} {
		b := api.KubernetesBackend{Namespace: ptr("shop"), Service: &x.service, Port: &x.port, Reach: ptr(api.KubernetesBackendReach(x.reach))}
		got, left := BackendsOf(c, k, in, b)
		if s := addressesOf(got); s != x.want || left != x.left {
			t.Errorf("%s %s %s: got %q and left out %d, want %q and %d", x.service, x.port, x.reach, s, left, x.want, x.left)
		}
	}
}

func TestClusterPublishesWebsites(t *testing.T) {
	c := withHome()
	for _, p := range Validate(c) {
		if slices.Contains([]string{"kubernetesClusters", "serverPools", "reverseProxies", "policies", "publishedServices"}, p.Path[0]) {
			t.Error(p)
		}
	}
	in := homeContents()
	before := asJSON(t, c)
	// Nobody has spoken to the operator yet: the ports are there, without servers.
	if l := Listeners(Effective(FollowClusters(c, nil))); len(l) != 1 || len(l[0].Services) != 2 {
		t.Fatalf("listeners without an operator: %+v", l)
	}
	filled := FollowClusters(c, map[string]api.KubernetesContents{"home": in})
	if asJSON(t, c) != before {
		t.Error("the configuration itself changed")
	}
	if !reflect.DeepEqual(filled, FollowClusters(filled, map[string]api.KubernetesContents{"home": in})) {
		t.Error("filling again changes something")
	}
	got := map[string]string{}
	e := Effective(filled)
	for _, s := range List(e.PublishedServices) {
		if PolicyOf(s.Name) != "portal" && PolicyOf(s.Name) != "own" || OfPortal(s.Name) {
			t.Errorf("%s does not belong to its policy", s.Name)
		}
		if PolicyOf(s.Name) == "portal" && (s.Protection == nil || *s.Protection.Mode != api.WebFirewallModeBlock) {
			t.Errorf("%s has no web firewall", s.Name)
		}
		got[strings.Join(List(s.HostNames), ",")+Str(s.Path)] = addressesOf(s.Servers)
	}
	want := map[string]string{
		"*.example.com": "", "own.example.com": "192.168.1.11#30080 192.168.1.12#30080",
		"shop.example.com/": "192.168.1.11#30080 192.168.1.12#30080", "shop.example.com/api": "192.168.1.200#80",
		"g.example.com/": "", "h.example.com/": "",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("published:\n%v\nwant:\n%v", got, want)
	}
	if !reflect.DeepEqual(e, Effective(e)) {
		t.Error("the effective configuration changes again")
	}
	// The rules do not depend on pods, which come and go.
	if z := ServersZone(c, c.Policies[0]); z != "servers" {
		t.Errorf("the servers are in zone %q", z)
	}
	if a, b := Listeners(Effective(c)), Listeners(e); a[0].Local != b[0].Local || len(a) != len(b) {
		t.Error("the listeners changed")
	}

	said := map[string]string{}
	for _, r := range ClusterRoutes(c, (*c.KubernetesClusters)[0], in) {
		said[r.Name+Str(r.Host)+r.Path] = Str(r.Message)
		if r.Accepted && !slices.Equal(List(r.Addresses), []string{"203.0.113.2"}) {
			t.Errorf("visitors find %s at %v", r.Name, List(r.Addresses))
		}
	}
	for k, want := range map[string]string{
		"ashop.example.com/": "", "ashop.example.com/api": "", "bshop.example.com/": "Ingress shop/a already", "cown.example.com/": "The reverse proxy own",
		"dshop.other.com/": "not among", "ex\n.example.com/": "not a host name", "ff.example.com/a b": "path", "gg.example.com/": "no pod", "hh.example.com/": "not in the zone",
	} {
		if s, ok := said[k]; !ok || want == "" && s != "" || !strings.Contains(s, want) {
			t.Errorf("%q: got %q, want %q", k, s, want)
		}
	}
}

func TestPoolFollowsContainer(t *testing.T) {
	c := network()
	c.Containers = &[]api.Container{{Name: "wiki", Image: "x", Interface: "dmz", Address: "192.168.1.50"}}
	c.ServerPools = &[]api.ServerPool{{Name: "wiki", Kubernetes: &api.KubernetesBackend{Container: ptr("wiki"), Port: ptr("8080")}}}
	c.Policies = []api.Policy{{Name: "wiki", From: "outside", Action: "allow", Services: &[]string{"http"}, SendTo: &api.SendTo{Pool: ptr("wiki"), Mode: ptr(api.SendToModeHttp)}}}
	servers := func() string { return addressesOf((*Effective(c).PublishedServices)[0].Servers) }
	if s := servers(); s != "192.168.1.50#8080" {
		t.Errorf("got %q", s)
	}
	if z := ServersZone(c, c.Policies[0]); z != "servers" {
		t.Errorf("zone %q", z)
	}
	(*c.Containers)[0].Address = "192.168.1.51"
	if s := servers(); s != "192.168.1.51#8080" {
		t.Errorf("after a new address: %q", s)
	}
	(*c.Containers)[0].Disabled = ptr(true)
	if s := servers(); s != "" {
		t.Errorf("turned off: %q", s)
	}
	for field, change := range map[string]func(k *api.KubernetesBackend){
		"container": func(k *api.KubernetesBackend) { k.Container = ptr("gone") },
		"port":      func(k *api.KubernetesBackend) { k.Port = ptr("http") },
		"cluster":   func(k *api.KubernetesBackend) { k.Container, k.Service = nil, ptr("web") },
		"service":   func(k *api.KubernetesBackend) { k.Container, k.Cluster, k.Service = nil, ptr("home"), ptr("we b") },
	} {
		d := Clone(c)
		change((*d.ServerPools)[0].Kubernetes)
		if !slices.ContainsFunc(Validate(d), func(p api.Problem) bool { return strings.Join(p.Path, " ") == "serverPools wiki kubernetes "+field }) {
			t.Errorf("nothing is said about %s: %v", field, Validate(d))
		}
	}
}

func TestClusterCertificatesCoverTheNames(t *testing.T) {
	c := withHome()
	(*c.Certificates)[0].Domains = []string{"else.example.net"}
	for _, own := range []bool{false, true} {
		(*c.ReverseProxies)[0].ClusterCertificates = &own
		found := slices.ContainsFunc(Validate(c), func(p api.Problem) bool {
			return strings.Contains(p.Message, "is not in the certificate") && p.Path[1] == (*c.ReverseProxies)[0].Name
		})
		if found == own {
			t.Errorf("with certificates of the cluster %v, a name missing in the certificate is a problem: %v", own, found)
		}
	}
}

// A reverse proxy without a chosen certificate finds them by name, also for what the cluster adds.
func TestClusterWebsitesFindCertificates(t *testing.T) {
	c := withHome()
	c.Certificates = &[]api.Certificate{{Name: "other", Challenge: "dns", Domains: []string{"*.example.net"}}, {Name: "shop", Challenge: "dns", Domains: []string{"shop.example.com"}}}
	r := &(*c.ReverseProxies)[0]
	r.Certificate, r.HostNames, r.CacheMegabytes = nil, &[]string{"*.example.net", "*.example.com"}, ptr(10)
	about := func() bool {
		return slices.ContainsFunc(Validate(c), func(p api.Problem) bool { return p.Path[0] == "reverseProxies" && p.Path[1] == "apps" })
	}
	if about() {
		t.Errorf("one certificate to fall back on is not enough: %v", Validate(c))
	}
	cache := 0
	for _, x := range List(FollowClusters(c, map[string]api.KubernetesContents{"home": homeContents()}).ReverseProxies) {
		if !Made(x.Name) {
			continue
		}
		want := "other"
		if List(x.HostNames)[0] == "shop.example.com" {
			want = "shop"
		}
		if Str(x.Certificate) != want {
			t.Errorf("%s shows %q, want %q", x.Name, Str(x.Certificate), want)
		}
		cache += Int(x.CacheMegabytes)
	}
	if cache == 0 || cache > 10 {
		t.Errorf("the caches have %d MB together", cache)
	}
	r.Mode = ptr(api.ReverseProxyModeTlsPassthrough)
	if r.CacheMegabytes = nil; !about() {
		t.Error("a cluster goes with tls-passthrough")
	}
}
