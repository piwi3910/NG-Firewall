package model

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// A load balancer can follow a Kubernetes service instead of naming servers. What
// runs on this firewall is in its configuration, so Effective finds those servers
// itself. What runs in another cluster is known only while the firewall runs: FollowClusters
// puts it in first. Nothing after that has to know about Kubernetes.

// OwnCluster stands for the containers and virtual machines on the firewall where
// clusters are listed.
const OwnCluster = "firewall"

// maxBackends limits how many servers come from one service.
const maxBackends = 64

var serviceRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
var portNameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// KubernetesName reports whether s can name a service or a namespace.
func KubernetesName(s string) bool { return serviceRE.MatchString(s) }

// KubernetesPortName reports whether s can name a port.
func KubernetesPortName(s string) bool { return portNameRE.MatchString(s) }

// OwnService is a container or a virtual machine that is not turned off.
type OwnService struct{ Name, Address string }

// OwnServices lists what can be a server on this firewall itself.
func OwnServices(c Config) []OwnService {
	var out []OwnService
	for _, x := range Containers(c) {
		if !Bool(x.Disabled) {
			out = append(out, OwnService{x.Name, x.Address})
		}
	}
	for _, x := range Machines(c) {
		if !Bool(x.Disabled) {
			out = append(out, OwnService{x.Name, x.Address})
		}
	}
	return out
}

// followsOwn returns the servers of a pool that follows something on this firewall.
func followsOwn(c Config, k api.KubernetesBackend) []api.PublishedServer {
	port, err := strconv.Atoi(Str(k.Port))
	if err != nil {
		return []api.PublishedServer{}
	}
	for _, x := range OwnServices(c) {
		if x.Name == Str(k.Container) {
			return []api.PublishedServer{{Name: x.Name, Address: x.Address, Port: port}}
		}
	}
	return []api.PublishedServer{}
}

// withOwnServers fills the pools that follow a container or machine here.
func withOwnServers(c Config) Config {
	own := func(p api.ServerPool) bool { return p.Kubernetes != nil && Str(p.Kubernetes.Container) != "" }
	if !slices.ContainsFunc(List(c.ServerPools), own) {
		return c
	}
	pools := slices.Clone(*c.ServerPools)
	for i, p := range pools {
		if own(p) {
			pools[i].Servers = followsOwn(c, *p.Kubernetes)
		}
	}
	c.ServerPools = &pools
	return c
}

// ClusterNamed finds a cluster that is not turned off.
func ClusterNamed(c Config, name string) (api.KubernetesCluster, bool) {
	for _, k := range List(c.KubernetesClusters) {
		if k.Name == name && !Bool(k.Disabled) {
			return k, true
		}
	}
	return api.KubernetesCluster{}, false
}

// InCluster tells whether the firewall may use an address as part of k. A cluster
// must not open a way to other zones or to the firewall itself. An address that no
// network of the configuration holds passes, such as one behind a learned route.
func InCluster(c Config, k api.KubernetesCluster, address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil || a.Zone() != "" || Forbidden(c, a) {
		return false
	}
	z := ZoneOf(c, a.Unmap())
	return z == "" || z == k.Zone
}

// servicePort finds the port that a pool or a route means.
func servicePort(s api.KubernetesService, want string) (api.KubernetesPort, bool) {
	if want == "" && len(s.Ports) == 1 {
		return s.Ports[0], true
	}
	for _, p := range s.Ports {
		if want != "" && (strconv.Itoa(p.Port) == want || Str(p.Name) == want) {
			return p, true
		}
	}
	return api.KubernetesPort{}, false
}

// Reaches lists the ways to a port of a service, the usual one first.
func Reaches(s api.KubernetesService, p api.KubernetesPort) []string {
	var out []string
	if Int(p.NodePort) > 0 {
		out = append(out, string(api.KubernetesBackendReachNodePort))
	}
	if len(List(s.Addresses)) > 0 {
		out = append(out, string(api.KubernetesBackendReachLoadBalancer))
	}
	return append(out, string(api.KubernetesBackendReachPod))
}

// BackendsOf returns the servers for a service in a cluster, and how many addresses
// are left out because they are not in the zone of the cluster. Their names follow
// from the addresses, so a server keeps its name when others come and go.
func BackendsOf(c Config, k api.KubernetesCluster, in api.KubernetesContents, b api.KubernetesBackend) (out []api.PublishedServer, leftOut int) {
	i := slices.IndexFunc(in.Services, func(s api.KubernetesService) bool {
		return s.Name == Str(b.Service) && s.Namespace == cmp.Or(Str(b.Namespace), "default")
	})
	out = []api.PublishedServer{}
	if i < 0 {
		return out, 0
	}
	s := in.Services[i]
	p, ok := servicePort(s, Str(b.Port))
	if !ok {
		return out, 0
	}
	reach := Reaches(s, p)[0]
	if b.Reach != nil && *b.Reach != "" {
		reach = string(*b.Reach)
	}
	seen := map[string]bool{}
	add := func(address string, port int) {
		at := net.JoinHostPort(address, strconv.Itoa(port))
		if address == "" || port < 1 || port > 65535 || seen[at] {
			return
		}
		seen[at] = true
		if !InCluster(c, k, address) {
			leftOut++
			return
		}
		name := strings.NewReplacer(".", "-", ":", "-").Replace(address) + "-" + strconv.Itoa(port)
		out = append(out, api.PublishedServer{Name: "k-" + name, Address: address, Port: port})
	}
	ends := List(p.Endpoints)
	switch api.KubernetesBackendReach(reach) {
	case api.KubernetesBackendReachNodePort:
		// Only nodes with a pod: others may refuse, and would take a detour.
		for _, e := range ends {
			add(Str(e.Node), Int(p.NodePort))
		}
	case api.KubernetesBackendReachLoadBalancer:
		if len(ends) > 0 {
			for _, a := range List(s.Addresses) {
				add(a, p.Port)
			}
		}
	default:
		for _, e := range ends {
			add(e.Address, e.Port)
		}
	}
	slices.SortFunc(out, func(a, b api.PublishedServer) int { return strings.Compare(a.Name, b.Name) })
	return out[:min(len(out), maxBackends)], leftOut
}

// FollowClusters fills in the servers of load balancers that follow a service in a cluster.
// live has what the operators told last. It leaves c alone, and filling again
// what is filled changes nothing.
func FollowClusters(c Config, live map[string]api.KubernetesContents) Config {
	pools := slices.Clone(List(c.ServerPools))
	changed := false
	for i, p := range pools {
		if p.Kubernetes == nil || Str(p.Kubernetes.Container) != "" || Made(p.Name) {
			continue
		}
		changed = true
		pools[i].Servers = []api.PublishedServer{}
		if k, ok := ClusterNamed(c, Str(p.Kubernetes.Cluster)); ok {
			pools[i].Servers, _ = BackendsOf(c, k, live[k.Name], *p.Kubernetes)
		}
	}
	if changed {
		c.ServerPools = &pools
	}
	if slices.ContainsFunc(List(c.ReverseProxies), func(r api.ReverseProxy) bool { return Made(r.Name) }) {
		return c
	}
	for _, k := range List(c.KubernetesClusters) {
		if !Bool(k.Disabled) {
			c = withRoutes(c, k, live[k.Name])
		}
	}
	return c
}

// withRoutes gives each name and path that a cluster asks for a reverse proxy of its
// own, with the settings of the one that answers for the cluster, and a copy of each
// policy that names that one. So the policy still decides who may come, and its web
// firewall and sign-in count for all of them.
func withRoutes(c Config, k api.KubernetesCluster, in api.KubernetesContents) Config {
	by := map[string][]api.ReverseProxy{}
	var pools []api.ServerPool
	certs := map[string]api.Certificate{}
	for _, x := range List(in.Certificates) {
		certs[x.Name] = api.Certificate{Name: k.Name + "/" + x.Name, Challenge: FromUpload, Domains: []string{}, Chain: &x.Chain, Key: &x.Key}
	}
	used := map[string]bool{}
	for _, a := range asks(c, k, in) {
		if len(a.proxies) == 0 {
			continue
		}
		pool := api.ServerPool{Name: k.Name + "/" + a.Namespace + "/" + a.Service + "/" + Str(a.Port), Kubernetes: ptr(a.backend(k))}
		if Bool(a.ServerTls) {
			pool.Name += "/tls"
			pool.ServerTls = ptr(api.ServerPoolServerTlsNoVerify)
		}
		if !used[pool.Name] {
			used[pool.Name] = true
			pool.Servers, _ = BackendsOf(c, k, in, *pool.Kubernetes)
			pools = append(pools, pool)
		}
		for _, r := range List(c.ReverseProxies) {
			if !slices.Contains(a.proxies, r.Name) {
				continue
			}
			name := r.Name
			r.Name, r.Uuid, r.Cluster, r.Pool, r.Path = r.Name+"/"+routeName(Str(a.Host), a.Path), nil, nil, pool.Name, &a.Path
			if (r.Mode == nil || *r.Mode == "" || *r.Mode == api.ReverseProxyModeHttps) && Str(r.Certificate) == "" && len(List(r.Certificates)) == 0 {
				// Names that no certificate has get one that the reverse proxy falls back on.
				found, missing := fitting(c, []string{Str(a.Host)})
				if len(missing) > 0 {
					found, _ = fitting(c, List(r.HostNames))
				}
				if len(found) > 0 {
					r.Certificate = &found[0]
				}
			}
			if Str(a.Host) != "" {
				r.HostNames = &[]string{*a.Host}
			}
			if x, ok := certs[Str(a.Certificate)]; ok && Bool(r.ClusterCertificates) && (r.Mode == nil || *r.Mode != api.ReverseProxyModeHttp) {
				r.Certificate = &x.Name
				if !used["certificate "+x.Name] {
					used["certificate "+x.Name] = true
					c.Certificates = ptr(append(slices.Clone(List(c.Certificates)), x))
				}
			}
			by[name] = append(by[name], r)
		}
	}
	if len(by) == 0 {
		return c
	}
	proxies := slices.Clone(List(c.ReverseProxies))
	for _, l := range by {
		for i := range l {
			if n := l[i].CacheMegabytes; n != nil {
				// Each of them has a cache, and a cluster must not use up the memory.
				l[i].CacheMegabytes = ptr(max(1, *n/len(l)))
			}
		}
		proxies = append(proxies, l...)
	}
	slices.SortStableFunc(proxies, func(a, b api.ReverseProxy) int { return cmp.Compare(b2i(Made(a.Name)), b2i(Made(b.Name))) })
	slices.SortFunc(proxies[len(List(c.ReverseProxies)):], func(a, b api.ReverseProxy) int { return strings.Compare(a.Name, b.Name) })
	each := func(ps []api.Policy) []api.Policy {
		var out []api.Policy
		for _, p := range ps {
			if p.SendTo != nil {
				for _, r := range by[Str(p.SendTo.ReverseProxy)] {
					_, route, _ := strings.Cut(r.Name, "/")
					q := p
					q.Name, q.Uuid, q.SendTo = p.Name+"/"+route, nil, &api.SendTo{ReverseProxy: &r.Name}
					out = append(out, q) // first, as the proxy takes the first of two that fit
				}
			}
			out = append(out, p)
		}
		return out
	}
	c.ReverseProxies, c.Policies = &proxies, each(c.Policies)
	c.ServerPools = ptr(slices.Concat(List(c.ServerPools), pools))
	if c.RuleSets != nil {
		sets := slices.Clone(*c.RuleSets)
		for i := range sets {
			sets[i].Policies = each(sets[i].Policies)
		}
		c.RuleSets = &sets
	}
	return c
}

// routeName makes a name for what follows a slash. It starts with a digit, see
// OfPortal, and has only what the proxy takes in names.
func routeName(host, path string) string {
	name := "0-" + strings.ReplaceAll(cmp.Or(host, "any"), "*", "any")
	if path != "/" {
		h := fnv.New32a()
		h.Write([]byte(path))
		name += fmt.Sprintf("-%08x", h.Sum32())
	}
	return name
}

// withClusterProxies gives reverse proxies that answer for a cluster an empty pool, for
// visitors who ask for something that the cluster does not have.
func withClusterProxies(c Config) Config {
	waits := func(r api.ReverseProxy) bool { return Str(r.Cluster) != "" && r.Pool == "" }
	if !slices.ContainsFunc(List(c.ReverseProxies), waits) {
		return c
	}
	proxies, pools := slices.Clone(*c.ReverseProxies), slices.Clone(List(c.ServerPools))
	for i, r := range proxies {
		if waits(r) {
			proxies[i].Pool = r.Name + "/none"
			pools = append(pools, api.ServerPool{Name: proxies[i].Pool, Servers: []api.PublishedServer{}, Kubernetes: &api.KubernetesBackend{Cluster: r.Cluster}})
		}
	}
	c.ReverseProxies, c.ServerPools = &proxies, &pools
	return c
}

func (v *checker) kubernetes() {
	zones := byName(v.c.Zones, func(z api.Zone) string { return z.Name })
	users := byName(v.c.Users, func(u api.User) string { return u.Name })
	clusters := List(v.c.KubernetesClusters)
	keys(v, "kubernetesClusters", clusters, func(k api.KubernetesCluster) string { return k.Name }, nameRE, nameRule)
	for _, k := range clusters {
		p := func(f string) []string { return at("kubernetesClusters", k.Name, f) }
		if k.Name == OwnCluster {
			v.add(p("name"), "%s stands for the containers and virtual machines on this firewall. Use another name", OwnCluster)
		}
		ref(v, zones, "zone", k.Zone, p("zone"))
		if Str(k.User) != "" {
			ref(v, users, "user", *k.User, p("user"))
		}
	}
}

// follows checks the service that a load balancer follows.
func (v *checker) follows(s api.ServerPool, p func(...string) []string) {
	k := *s.Kubernetes
	f := func(n string) []string { return p("kubernetes", n) }
	if len(s.Servers) > 0 {
		v.add(p("servers"), "The servers come from Kubernetes. Remove the others, or the service")
	}
	if k.Reach != nil && *k.Reach != "" && !k.Reach.Valid() {
		v.add(f("reach"), "%q is not a way to a service", *k.Reach)
	}
	port := Str(k.Port)
	n, err := strconv.Atoi(port)
	if err == nil && (n < 1 || n > 65535) {
		v.add(f("port"), "The port must be between 1 and 65535")
	}
	if Str(k.Container) != "" {
		own := append(byNames(Containers(v.c), func(x api.Container) string { return x.Name }), byNames(Machines(v.c), func(x api.VirtualMachine) string { return x.Name })...)
		if !slices.Contains(own, *k.Container) {
			v.add(f("container"), "There is no container or virtual machine named %q on this firewall", *k.Container)
		}
		if err != nil {
			v.add(f("port"), "Enter the number of the port")
		}
		if Str(k.Cluster) != "" || Str(k.Service) != "" || Str(k.Namespace) != "" || k.Reach != nil && *k.Reach != "" {
			v.add(f("container"), "Choose a container on this firewall or a service in a cluster, not both")
		}
		return
	}
	ref(v, byName(List(v.c.KubernetesClusters), func(k api.KubernetesCluster) string { return k.Name }), "Kubernetes cluster", Str(k.Cluster), f("cluster"))
	if !KubernetesName(Str(k.Service)) {
		v.add(f("service"), "Enter the name of a service, such as web")
	}
	if n := Str(k.Namespace); n != "" && !KubernetesName(n) {
		v.add(f("namespace"), "%q is not a namespace", n)
	}
	if err != nil && port != "" && !KubernetesPortName(port) {
		v.add(f("port"), "%q is not the number or name of a port", port)
	}
}

func byNames[T any](l []T, name func(T) string) []string {
	out := make([]string, 0, len(l))
	for _, x := range l {
		out = append(out, name(x))
	}
	return out
}

// allPolicies lists all policies of c, also those of rule sets.
func allPolicies(c Config) []api.Policy {
	out := slices.Clone(c.Policies)
	for _, s := range List(c.RuleSets) {
		out = append(out, s.Policies...)
	}
	return out
}

// takenNames maps the host names that people gave to something on the firewall to
// what that is. A cluster must not take one of them over.
func takenNames(c Config) map[string]string {
	out := map[string]string{}
	add := func(what string, names []string) {
		for _, n := range names {
			if n = strings.ToLower(n); out[n] == "" {
				out[n] = what
			}
		}
	}
	for _, r := range List(c.ReverseProxies) {
		if Str(r.Cluster) == "" && !Made(r.Name) {
			add("The reverse proxy "+r.Name, List(r.HostNames))
		}
	}
	for _, p := range allPolicies(c) {
		if p.SendTo != nil && !Made(p.Name) {
			add("The policy "+p.Name, List(p.SendTo.HostNames))
		}
	}
	for _, s := range List(c.PublishedServices) {
		if !Made(s.Name) {
			add("The published service "+s.Name, List(s.HostNames))
		}
	}
	if p, on := Portal(c); on && Str(p.HostName) != "" {
		add("The SSL VPN portal", []string{*p.HostName})
		for _, a := range PortalApps(c) {
			if AppKind(a) == api.PortalAppKindWebsite {
				add("The SSL VPN portal", []string{AppHost(c, a)})
			}
		}
	}
	return out
}

// answers reports whether a reverse proxy lets a cluster use a host name. An empty
// one stands for every name.
func answers(r api.ReverseProxy, host string) bool {
	names := List(r.HostNames)
	return len(names) == 0 || host != "" && slices.ContainsFunc(names, func(n string) bool { return covers(n, host) })
}

// ask is a route of a cluster with what the firewall makes of it.
type ask struct {
	api.KubernetesRoute
	proxies []string // that answer for it. None means it is refused
	why     string
}

// asks judges the routes of a cluster. The first one that wants a name and path gets it.
func asks(c Config, k api.KubernetesCluster, in api.KubernetesContents) []ask {
	var proxies []api.ReverseProxy
	for _, r := range List(c.ReverseProxies) {
		if Str(r.Cluster) == k.Name && !Made(r.Name) {
			proxies = append(proxies, r)
		}
	}
	taken := takenNames(c)
	first := map[string]string{}
	var out []ask
	for _, r := range List(in.Routes) {
		a := ask{KubernetesRoute: r}
		host := strings.ToLower(Str(r.Host))
		if host != "" {
			a.Host = &host
		}
		where := host + " " + r.Path + " " + strconv.FormatBool(Bool(r.Exact))
		switch {
		case host != "" && !publicName(host):
			a.why = "This is not a host name"
		case !pathRE.MatchString(r.Path):
			a.why = "The path is not one that the firewall can use"
		case Bool(r.Exact):
			a.why = "The firewall only takes paths of the type Prefix, which include what is below them"
		case len(proxies) == 0:
			a.why = "No reverse proxy on the firewall answers for this cluster"
		case taken[host] != "" && host != "":
			a.why = taken[host] + " on the firewall already answers to this name"
		case first[where] != "":
			a.why = first[where] + " already has this name and path"
		default:
			for _, p := range proxies {
				if answers(p, host) {
					a.proxies = append(a.proxies, p.Name)
				}
			}
			if len(a.proxies) == 0 {
				a.why = "The name is not among the host names that the reverse proxy on the firewall allows"
			} else {
				first[where] = r.Kind + " " + r.Namespace + "/" + r.Name
			}
		}
		out = append(out, a)
	}
	return out
}

// backend is the service that a route leads to.
func (a ask) backend(k api.KubernetesCluster) api.KubernetesBackend {
	return api.KubernetesBackend{Cluster: &k.Name, Namespace: &a.Namespace, Service: &a.Service, Port: a.Port}
}

// ClusterRoutes tells what the firewall makes of each route of a cluster.
func ClusterRoutes(c Config, k api.KubernetesCluster, in api.KubernetesContents) []api.KubernetesRouteStatus {
	out := []api.KubernetesRouteStatus{}
	policies := active(allPolicies(c))
	for _, a := range asks(c, k, in) {
		s := api.KubernetesRouteStatus{Kind: a.Kind, Namespace: a.Namespace, Name: a.Name, Host: a.Host, Path: a.Path, Service: a.Service, Accepted: len(a.proxies) > 0}
		say := a.why
		if s.Accepted {
			s.ReverseProxy = ptr(strings.Join(a.proxies, ", "))
			used := on(policies, func(p api.Policy) *bool {
				return ptr(p.SendTo == nil || !slices.Contains(a.proxies, Str(p.SendTo.ReverseProxy)))
			})
			if as := visitorsAt(c, used); len(as) > 0 {
				s.Addresses = &as
			}
			servers, left := BackendsOf(c, k, in, a.backend(k))
			switch {
			case len(used) == 0:
				say = "No policy on the firewall sends visitors to this reverse proxy yet"
			case len(servers) == 0 && left > 0:
				say = "The servers of the service are not in the zone of the cluster"
			case len(servers) == 0:
				say = "The service has no pod that is ready, or not this port"
			}
		}
		if say != "" {
			s.Message = &say
		}
		out = append(out, s)
	}
	return out
}

// visitorsAt lists the fixed addresses at which policies expect visitors.
func visitorsAt(c Config, policies []api.Policy) []string {
	var out []string
	add := func(a netip.Addr) {
		if s := a.String(); a.IsValid() && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	objects := objectsOf(c)
	for _, p := range policies {
		named, ok := firewallAddresses(objects, p)
		for _, a := range named {
			x, _ := netip.ParseAddr(a)
			add(x)
		}
		if !ok || len(named) > 0 {
			continue
		}
		for _, z := range c.Zones {
			if z.Name != p.From {
				continue
			}
			for _, i := range c.Interfaces {
				if !slices.Contains(z.Interfaces, i.Name) {
					continue
				}
				for _, a := range List(i.Addresses) {
					if x, err := netip.ParsePrefix(a); err == nil {
						add(x.Addr())
					}
				}
			}
		}
	}
	return out
}

// clusterNames reports whether the host names of s are for a cluster to use, with
// certificates of its own. The one of the firewall is then only for names without.
// It need not have them all, and must not stop what a cluster asks for later.
func (v *checker) clusterNames(s api.PublishedService) bool {
	r := WebsiteOf(v.c, s)
	return Made(r.Name) || Str(r.Cluster) != "" && Bool(r.ClusterCertificates)
}
