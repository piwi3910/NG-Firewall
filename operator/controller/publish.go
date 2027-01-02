package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// speak is how often the firewall hears from the operator when nothing changes.
	speak = time.Minute
	// secretsFor is how long a certificate is used before the secret is read again.
	secretsFor = time.Minute
	// ClassController is the controller in the GatewayClass for the firewall.
	ClassController = "guard.kuvryn.io/gateway"
	protocolNote    = "guard.kuvryn.io/backend-protocol"
)

var (
	classKind = schema.GroupVersionKind{Group: gatewayKind.Group, Version: "v1", Kind: "GatewayClass"}
	routeKind = schema.GroupVersionKind{Group: gatewayKind.Group, Version: "v1", Kind: "HTTPRoute"}
)

// Publisher tells the firewall which services the cluster has, where their pods are,
// and which websites the Ingresses and HTTPRoutes for the firewall want. It works once
// the secret of the firewall has the key cluster.
type Publisher struct {
	client.Client
	// Secrets reads secrets one by one. They are not worth keeping all of them.
	Secrets  client.Reader
	Firewall *Firewall
	// Class is the name of the Ingress class and the Gateway class of the firewall.
	Class string
	// Namespaces limits what the firewall hears about. Empty means all.
	Namespaces []string
	Version    string
	Events     record.EventRecorder

	manager ctrl.Manager
	changed chan struct{}
	watched map[string]bool
	now     func() time.Time
	secrets map[string]secret
	told    map[string]string // the last message about a resource
	last    *api.KubernetesContents
	at      time.Time
}

type secret struct {
	chain, key string
	at         time.Time
}

// Setup adds the publisher to the manager.
func (p *Publisher) Setup(mgr ctrl.Manager) error {
	p.manager = mgr
	p.prepare()
	return mgr.Add(p)
}

func (p *Publisher) prepare() {
	p.changed = make(chan struct{}, 1)
	p.watched, p.secrets, p.told, p.now = map[string]bool{}, map[string]secret{}, map[string]string{}, time.Now
}

func (p *Publisher) poke(any) {
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

// watch follows a kind from now on.
func (p *Publisher) watch(ctx context.Context, name string, obj client.Object) error {
	if p.watched[name] {
		return nil
	}
	i, err := p.manager.GetCache().GetInformer(ctx, obj)
	if err != nil {
		return err
	}
	if _, err := i.AddEventHandler(toolscache.ResourceEventHandlerFuncs{AddFunc: p.poke, UpdateFunc: func(_, o any) { p.poke(o) }, DeleteFunc: p.poke}); err != nil {
		return err
	}
	p.watched[name] = true
	return nil
}

// gatewayAPI reports whether the cluster has the Gateway API. It can be added later.
func (p *Publisher) gatewayAPI() bool {
	if p.manager == nil {
		return true
	}
	_, err := p.manager.GetRESTMapper().RESTMapping(routeKind.GroupKind(), routeKind.Version)
	return err == nil
}

// Start runs until ctx ends. It is part of manager.Runnable.
func (p *Publisher) Start(ctx context.Context) error {
	l := log.FromContext(ctx).WithName("services")
	said := ""
	for {
		wait := speak
		if name, err := p.cluster(); err != nil {
			l.Error(err, "cannot read the name of the cluster")
			wait = retry
		} else if name != "" {
			if err := p.step(ctx, name); err != nil {
				if err.Error() != said {
					l.Info("the firewall does not know the services", "reason", reasonOf(err), "message", err.Error())
				}
				said, wait = err.Error(), retry
			} else {
				if said != "" || p.at.IsZero() {
					l.Info("the firewall knows the services", "cluster", name)
				}
				said = ""
			}
		}
		// A rollout changes many pods. Changes within this time go out together.
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(gather):
		}
		changed := p.changed
		if said != "" {
			changed = nil // a firewall that refuses is not asked for each pod
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-time.After(wait):
		}
	}
}

// cluster is the name that the firewall has for this cluster.
func (p *Publisher) cluster() (string, error) {
	b, err := os.ReadFile(filepath.Join(p.Firewall.Dir, "cluster"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return strings.TrimSpace(string(b)), err
}

func (p *Publisher) step(ctx context.Context, name string) error {
	gateways := p.gatewayAPI()
	if p.manager != nil {
		kinds := map[string]client.Object{"Service": &corev1.Service{}, "EndpointSlice": &discoveryv1.EndpointSlice{}, "Node": &corev1.Node{}, "Ingress": &networkingv1.Ingress{}, "Namespace": &corev1.Namespace{}}
		if gateways {
			for _, k := range []schema.GroupVersionKind{classKind, gatewayKind, routeKind} {
				kinds[k.Kind] = one(k)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(kinds)) {
			if err := p.watch(ctx, k, kinds[k]); err != nil {
				return failed(reasonSources, "Cannot watch %s: %v", k, err)
			}
		}
	}
	v, err := p.look(ctx, gateways)
	if err != nil {
		return failed(reasonSources, "%v", err)
	}
	if p.last != nil && reflect.DeepEqual(*p.last, v.contents) && p.now().Sub(p.at) < speak {
		return nil
	}
	p.last = nil
	c, err := p.Firewall.connect()
	if err != nil {
		return err
	}
	r, err := c.ReplaceKubernetesClusterWithResponse(ctx, name, v.contents)
	if err != nil {
		return unreachable(err)
	}
	if r.JSON200 == nil {
		if r.StatusCode() == 404 {
			return failed(reasonMissing, "The firewall has no Kubernetes cluster %s, or it is turned off. Commit this there: set kubernetes-cluster %s zone ZONE", name, name)
		}
		return refused(r.StatusCode(), r.JSONDefault, name)
	}
	p.last, p.at = &v.contents, p.now()
	return p.report(ctx, v, *r.JSON200)
}

// view is what the operator sees in the cluster.
type view struct {
	contents  api.KubernetesContents
	ingresses []networkingv1.Ingress
	classes   []unstructured.Unstructured
	gateways  []unstructured.Unstructured
	routes    []unstructured.Unstructured
	// refused says why the operator itself leaves something out.
	refused map[string][]string
}

func (v *view) refuse(key, format string, args ...any) {
	v.refused[key] = append(v.refused[key], fmt.Sprintf(format, args...))
}

func one(k schema.GroupVersionKind) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(k)
	return u
}

func (p *Publisher) unstructured(ctx context.Context, k schema.GroupVersionKind) ([]unstructured.Unstructured, error) {
	l := &unstructured.UnstructuredList{}
	l.SetGroupVersionKind(k.GroupVersion().WithKind(k.Kind + "List"))
	err := p.List(ctx, l)
	return l.Items, err
}

func (p *Publisher) in(namespace string) bool {
	return len(p.Namespaces) == 0 || slices.Contains(p.Namespaces, namespace)
}

// oldest puts what came first in front, because that keeps its name and path.
func oldest(a, b client.Object) int {
	at, bt := a.GetCreationTimestamp(), b.GetCreationTimestamp()
	return cmp.Or(at.Compare(bt.Time), strings.Compare(a.GetNamespace()+"/"+a.GetName(), b.GetNamespace()+"/"+b.GetName()))
}

func (p *Publisher) look(ctx context.Context, gateways bool) (*view, error) {
	v := &view{refused: map[string][]string{}}
	v.contents.Operator = &p.Version
	var err error
	if v.contents.Services, err = p.services(ctx); err != nil {
		return nil, err
	}
	var routes []api.KubernetesRoute
	var l networkingv1.IngressList
	if err := p.List(ctx, &l); err != nil {
		return nil, err
	}
	for _, i := range l.Items {
		if p.in(i.Namespace) && p.mine(i) {
			v.ingresses = append(v.ingresses, i)
		}
	}
	slices.SortFunc(v.ingresses, func(a, b networkingv1.Ingress) int { return oldest(&a, &b) })
	for _, i := range v.ingresses {
		routes = append(routes, v.ingress(i)...)
	}
	if gateways {
		if err := p.gateways(ctx, v); err != nil {
			return nil, err
		}
		names, err := p.labels(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range v.routes {
			routes = append(routes, v.httpRoute(r, names)...)
		}
	}
	if len(routes) > 0 {
		v.contents.Routes = &routes
	}
	var certs []api.KubernetesCertificate
	seen := map[string]bool{}
	for i, r := range routes {
		n := value(r.Certificate)
		if n == "" {
			continue
		}
		if s, ok := p.certificate(ctx, n); !ok {
			routes[i].Certificate = nil
		} else if !seen[n] {
			seen[n] = true
			certs = append(certs, api.KubernetesCertificate{Name: n, Chain: s.chain, Key: s.key})
		}
	}
	if len(certs) > 0 {
		v.contents.Certificates = &certs
	}
	return v, nil
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// services lists the services with a TCP port, and the pods behind them that are ready.
func (p *Publisher) services(ctx context.Context) ([]api.KubernetesService, error) {
	var nodes corev1.NodeList
	var slicesOf discoveryv1.EndpointSliceList
	var all corev1.ServiceList
	for _, l := range []client.ObjectList{&nodes, &slicesOf, &all} {
		if err := p.List(ctx, l); err != nil {
			return nil, err
		}
	}
	nodeIP := map[string]string{}
	for _, n := range nodes.Items {
		for _, a := range n.Status.Addresses {
			if a.Type == corev1.NodeInternalIP && nodeIP[n.Name] == "" {
				nodeIP[n.Name] = a.Address
			}
		}
	}
	type key struct{ namespace, service, port string }
	ends := map[key][]api.KubernetesEndpoint{}
	for _, s := range slicesOf.Items {
		name := s.Labels[discoveryv1.LabelServiceName]
		if name == "" || !p.in(s.Namespace) || s.AddressType == discoveryv1.AddressTypeFQDN {
			continue
		}
		for _, port := range s.Ports {
			if port.Port == nil || port.Protocol != nil && *port.Protocol != corev1.ProtocolTCP {
				continue
			}
			k := key{s.Namespace, name, value(port.Name)}
			for _, e := range s.Endpoints {
				if r := e.Conditions.Ready; len(e.Addresses) == 0 || r != nil && !*r {
					continue
				}
				x := api.KubernetesEndpoint{Address: e.Addresses[0], Port: int(*port.Port), Node: optional(nodeIP[value(e.NodeName)])}
				// In a cluster with IPv4 and IPv6 a pod is in two slices.
				if !slices.ContainsFunc(ends[k], func(o api.KubernetesEndpoint) bool { return reflect.DeepEqual(o, x) }) {
					ends[k] = append(ends[k], x)
				}
			}
		}
	}
	out := []api.KubernetesService{}
	for _, s := range all.Items {
		if !p.in(s.Namespace) || s.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		x := api.KubernetesService{Namespace: s.Namespace, Name: s.Name, Ports: []api.KubernetesPort{}}
		for _, port := range s.Spec.Ports {
			if port.Protocol != "" && port.Protocol != corev1.ProtocolTCP {
				continue
			}
			y := api.KubernetesPort{Name: optional(port.Name), Port: int(port.Port)}
			if port.NodePort > 0 {
				n := int(port.NodePort)
				y.NodePort = &n
			}
			if es := ends[key{s.Namespace, s.Name, port.Name}]; len(es) > 0 {
				slices.SortFunc(es, func(a, b api.KubernetesEndpoint) int {
					return cmp.Or(strings.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port))
				})
				y.Endpoints = &es
			}
			x.Ports = append(x.Ports, y)
		}
		if len(x.Ports) == 0 {
			continue
		}
		// Not spec.externalIPs: whoever makes a service can write anything there.
		var as []string
		for _, a := range s.Status.LoadBalancer.Ingress {
			if a.IP != "" {
				as = append(as, a.IP)
			}
		}
		if slices.Sort(as); len(as) > 0 {
			x.Addresses = &as
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b api.KubernetesService) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Name, b.Name))
	})
	return out, nil
}

// certificate reads a secret with a certificate. Without the right to read secrets, the
// firewall shows a certificate of its own.
func (p *Publisher) certificate(ctx context.Context, name string) (secret, bool) {
	s, ok := p.secrets[name]
	if !ok || p.now().Sub(s.at) >= secretsFor {
		s = secret{at: p.now()}
		ns, n, _ := strings.Cut(name, "/")
		var x corev1.Secret
		err := p.Secrets.Get(ctx, types.NamespacedName{Namespace: ns, Name: n}, &x)
		problem := ""
		switch {
		case apierrors.IsForbidden(err):
			problem = "The operator may not read certificates, so the firewall shows its own. Apply operator/deploy/certificates.yaml to change that"
		case err != nil:
			problem = err.Error()
		case x.Type != corev1.SecretTypeTLS:
			problem = "it is not of the type " + string(corev1.SecretTypeTLS)
		default:
			s.chain, s.key = string(x.Data[corev1.TLSCertKey]), string(x.Data[corev1.TLSPrivateKeyKey])
		}
		if k := "certificate " + name; problem != p.told[k] {
			if p.told[k] = problem; problem != "" {
				log.FromContext(ctx).Info("a certificate is not used", "secret", name, "message", problem)
			}
		}
		p.secrets[name] = s
	}
	return s, s.chain != "" && s.key != ""
}

func (p *Publisher) mine(i networkingv1.Ingress) bool {
	if c := i.Spec.IngressClassName; c != nil {
		return *c == p.Class
	}
	return i.Annotations["kubernetes.io/ingress.class"] == p.Class
}

func keyOf(kind string, o client.Object) string {
	return kind + " " + o.GetNamespace() + "/" + o.GetName()
}

// ingress takes an Ingress apart into one route for each name and path.
func (v *view) ingress(i networkingv1.Ingress) []api.KubernetesRoute {
	key := keyOf("Ingress", &i)
	wantsTLS := strings.EqualFold(i.Annotations[protocolNote], "https")
	var out []api.KubernetesRoute
	add := func(host, path string, exact bool, b networkingv1.IngressBackend) {
		if b.Service == nil {
			v.refuse(key, "Only services can be behind the firewall, not other resources")
			return
		}
		r := api.KubernetesRoute{Kind: "Ingress", Namespace: i.Namespace, Name: i.Name, Host: optional(host), Path: cmp.Or(path, "/"), Service: b.Service.Name, Port: optional(b.Service.Port.Name)}
		if n := b.Service.Port.Number; n > 0 {
			r.Port = optional(strconv.Itoa(int(n)))
		}
		if exact {
			r.Exact = &exact
		}
		if wantsTLS {
			r.ServerTls = &wantsTLS
		}
		for _, t := range i.Spec.TLS {
			if t.SecretName != "" && (len(t.Hosts) == 0 || slices.ContainsFunc(t.Hosts, func(h string) bool { return fits(h, host) })) {
				r.Certificate = optional(i.Namespace + "/" + t.SecretName)
				break
			}
		}
		out = append(out, r)
	}
	for _, r := range i.Spec.Rules {
		if r.HTTP == nil {
			if i.Spec.DefaultBackend != nil {
				add(r.Host, "/", false, *i.Spec.DefaultBackend)
			}
			continue
		}
		for _, x := range r.HTTP.Paths {
			add(r.Host, x.Path, x.PathType != nil && *x.PathType == networkingv1.PathTypeExact, x.Backend)
		}
	}
	if b := i.Spec.DefaultBackend; b != nil && len(i.Spec.Rules) == 0 {
		add("", "/", false, *b)
	}
	return out
}

// fits reports whether a name, maybe with a star in front, stands for host.
func fits(name, host string) bool {
	if strings.EqualFold(name, host) {
		return true
	}
	parent, ok := strings.CutPrefix(strings.ToLower(name), "*.")
	_, rest, _ := strings.Cut(strings.ToLower(host), ".")
	return ok && rest == parent
}

// labels are those of all namespaces.
func (p *Publisher) labels(ctx context.Context) (map[string]map[string]string, error) {
	var l corev1.NamespaceList
	if err := p.List(ctx, &l); err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for _, n := range l.Items {
		out[n.Name] = n.Labels
	}
	return out, nil
}

// gateways finds the Gateways for the firewall and the HTTPRoutes that name them.
func (p *Publisher) gateways(ctx context.Context, v *view) error {
	classes, err := p.unstructured(ctx, classKind)
	if err != nil {
		return err
	}
	mine := map[string]bool{}
	for _, c := range classes {
		if s, _, _ := unstructured.NestedString(c.Object, "spec", "controllerName"); s == ClassController {
			mine[c.GetName()] = true
			v.classes = append(v.classes, c)
		}
	}
	all, err := p.unstructured(ctx, gatewayKind)
	if err != nil {
		return err
	}
	for _, g := range all {
		if s, _, _ := unstructured.NestedString(g.Object, "spec", "gatewayClassName"); mine[s] && p.in(g.GetNamespace()) {
			v.gateways = append(v.gateways, g)
		}
	}
	routes, err := p.unstructured(ctx, routeKind)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if p.in(r.GetNamespace()) && len(v.parents(r)) > 0 {
			v.routes = append(v.routes, r)
		}
	}
	slices.SortFunc(v.routes, func(a, b unstructured.Unstructured) int { return oldest(&a, &b) })
	return nil
}

// objects returns a list of objects at a place in o.
func objects(o map[string]any, fields ...string) []map[string]any {
	l, _, _ := unstructured.NestedSlice(o, fields...)
	var out []map[string]any
	for _, x := range l {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func text(o map[string]any, fields ...string) string {
	s, _, _ := unstructured.NestedString(o, fields...)
	return s
}

type parent struct {
	ref     map[string]any
	gateway unstructured.Unstructured
}

// parents lists the Gateways for the firewall that a route names.
func (v *view) parents(r unstructured.Unstructured) []parent {
	var out []parent
	for _, ref := range objects(r.Object, "spec", "parentRefs") {
		if cmp.Or(text(ref, "kind"), "Gateway") != "Gateway" || cmp.Or(text(ref, "group"), gatewayKind.Group) != gatewayKind.Group {
			continue
		}
		for _, g := range v.gateways {
			if g.GetName() == text(ref, "name") && g.GetNamespace() == cmp.Or(text(ref, "namespace"), r.GetNamespace()) {
				out = append(out, parent{ref, g})
			}
		}
	}
	return out
}

// listeners lists the parts of a Gateway that take a route from a namespace.
func listeners(p parent, r unstructured.Unstructured, labels map[string]map[string]string) []map[string]any {
	var out []map[string]any
	for _, l := range objects(p.gateway.Object, "spec", "listeners") {
		if s := text(p.ref, "sectionName"); s != "" && s != text(l, "name") {
			continue
		}
		if proto := text(l, "protocol"); proto != "HTTP" && proto != "HTTPS" {
			continue
		}
		if port, ok, _ := unstructured.NestedInt64(p.ref, "port"); ok {
			if at, _, _ := unstructured.NestedInt64(l, "port"); at != port {
				continue
			}
		}
		switch cmp.Or(text(l, "allowedRoutes", "namespaces", "from"), "Same") {
		case "All":
		case "Same":
			if r.GetNamespace() != p.gateway.GetNamespace() {
				continue
			}
		case "Selector":
			m, _, _ := unstructured.NestedMap(l, "allowedRoutes", "namespaces", "selector")
			if !selects(m, labels[r.GetNamespace()]) {
				continue
			}
		default:
			continue
		}
		out = append(out, l)
	}
	return out
}

// httpRoute takes an HTTPRoute apart into one route for each name and path.
func (v *view) httpRoute(r unstructured.Unstructured, labels map[string]map[string]string) []api.KubernetesRoute {
	key := keyOf("HTTPRoute", &r)
	type name struct{ host, certificate string }
	var names []name
	allowed := false
	hosts, _, _ := unstructured.NestedStringSlice(r.Object, "spec", "hostnames")
	for _, p := range v.parents(r) {
		for _, l := range listeners(p, r, labels) {
			allowed = true
			on := text(l, "hostname")
			cert := ""
			for _, c := range objects(l, "tls", "certificateRefs") {
				if ns := cmp.Or(text(c, "namespace"), p.gateway.GetNamespace()); ns == p.gateway.GetNamespace() && cert == "" {
					cert = ns + "/" + text(c, "name")
				}
			}
			var fit []string
			switch {
			case len(hosts) == 0:
				fit = []string{on}
			case on == "":
				fit = hosts
			default:
				for _, h := range hosts {
					if fits(on, h) {
						fit = append(fit, h)
					} else if fits(h, on) {
						fit = append(fit, on)
					}
				}
			}
			for _, h := range fit {
				i := slices.IndexFunc(names, func(n name) bool { return n.host == h })
				if i < 0 {
					names = append(names, name{h, cert})
				} else if names[i].certificate == "" {
					names[i].certificate = cert
				}
			}
		}
	}
	switch {
	case !allowed:
		v.refuse(key, "No listener of the Gateway takes routes from this namespace")
		return nil
	case len(names) == 0:
		v.refuse(key, "The names are not those of a listener of the Gateway")
		return nil
	}
	var out []api.KubernetesRoute
	for i, rule := range objects(r.Object, "spec", "rules") {
		var behind []map[string]any
		for _, b := range objects(rule, "backendRefs") {
			if w, ok, _ := unstructured.NestedInt64(b, "weight"); !ok || w > 0 {
				behind = append(behind, b)
			}
		}
		_, filters := rule["filters"]
		switch {
		case filters:
			v.refuse(key, "Rule %d has filters, which the firewall does not know. Set rewrites and headers on the firewall", i+1)
			continue
		case len(behind) != 1:
			v.refuse(key, "Rule %d needs one service. The firewall does not divide visitors among several", i+1)
			continue
		case cmp.Or(text(behind[0], "kind"), "Service") != "Service" || text(behind[0], "group") != "":
			v.refuse(key, "Rule %d leads to something other than a service", i+1)
			continue
		case cmp.Or(text(behind[0], "namespace"), r.GetNamespace()) != r.GetNamespace():
			v.refuse(key, "Rule %d leads to a service in another namespace, which the firewall does not do", i+1)
			continue
		}
		port := ""
		if n, ok, _ := unstructured.NestedInt64(behind[0], "port"); ok {
			port = strconv.FormatInt(n, 10)
		}
		matches := objects(rule, "matches")
		if len(matches) == 0 {
			matches = []map[string]any{{}}
		}
		for _, m := range matches {
			if len(objects(m, "headers"))+len(objects(m, "queryParams")) > 0 || text(m, "method") != "" {
				// Without the condition it would answer for more than it should.
				v.refuse(key, "Rule %d looks at headers, the method or the query, which the firewall does not know here", i+1)
				continue
			}
			kind := cmp.Or(text(m, "path", "type"), "PathPrefix")
			if kind != "PathPrefix" && kind != "Exact" {
				v.refuse(key, "Rule %d has a path of the type %s, which the firewall does not know", i+1, kind)
				continue
			}
			for _, n := range names {
				x := api.KubernetesRoute{Kind: "HTTPRoute", Namespace: r.GetNamespace(), Name: r.GetName(), Host: optional(n.host), Path: cmp.Or(text(m, "path", "value"), "/"),
					Service: text(behind[0], "name"), Port: optional(port), Certificate: optional(n.certificate)}
				if exact := kind == "Exact"; exact {
					x.Exact = &exact
				}
				out = append(out, x)
			}
		}
	}
	return out
}

// result is what became of an Ingress or an HTTPRoute.
type result struct {
	accepted  bool
	addresses []string
	problems  []string
}

func (r result) message() string {
	if len(r.problems) == 0 {
		return "The firewall answers for it"
	}
	return strings.Join(r.problems, ". ")
}

// report writes into the cluster what the firewall made of everything.
func (p *Publisher) report(ctx context.Context, v *view, a api.KubernetesAnswer) error {
	of := map[string]*result{}
	get := func(key string) *result {
		if of[key] == nil {
			of[key] = &result{}
		}
		return of[key]
	}
	for key, l := range v.refused {
		get(key).problems = append(get(key).problems, l...)
	}
	for _, r := range a.Routes {
		x := get(r.Kind + " " + r.Namespace + "/" + r.Name)
		x.accepted = x.accepted || r.Accepted
		if r.Addresses != nil {
			x.addresses = append(x.addresses, *r.Addresses...)
		}
		if m := value(r.Message); m != "" {
			if s := value(r.Host) + r.Path + ": " + m; !slices.Contains(x.problems, s) {
				x.problems = append(x.problems, s)
			}
		}
	}
	var errs []error
	say := func(o client.Object, key string) *result {
		x := get(key)
		slices.Sort(x.addresses)
		x.addresses = slices.Compact(x.addresses)
		if m := x.message(); m != p.told[key] && (len(x.problems) > 0 || p.told[key] != "") {
			kind, reason := corev1.EventTypeNormal, "Published"
			if len(x.problems) > 0 {
				kind, reason = corev1.EventTypeWarning, "NotPublished"
			}
			p.Events.Event(o, kind, reason, m[:min(len(m), 1000)])
		}
		p.told[key] = x.message()
		return x
	}
	for _, i := range v.ingresses {
		x := say(&i, keyOf("Ingress", &i))
		before := i.DeepCopy()
		i.Status.LoadBalancer.Ingress = nil
		for _, a := range x.addresses {
			i.Status.LoadBalancer.Ingress = append(i.Status.LoadBalancer.Ingress, networkingv1.IngressLoadBalancerIngress{IP: a})
		}
		if !reflect.DeepEqual(before.Status.LoadBalancer.Ingress, i.Status.LoadBalancer.Ingress) {
			errs = append(errs, client.IgnoreNotFound(p.Status().Patch(ctx, &i, client.MergeFrom(before))))
		}
	}
	at := map[string][]string{} // addresses of each Gateway
	for _, r := range v.routes {
		x := say(&r, keyOf("HTTPRoute", &r))
		before := r.DeepCopy()
		var all []any
		old := objects(r.Object, "status", "parents")
		for _, o := range old {
			if text(o, "controllerName") != ClassController {
				all = append(all, o)
			}
		}
		for _, g := range v.parents(r) {
			k := keyOf("Gateway", &g.gateway)
			at[k] = append(at[k], x.addresses...)
			var conds []any
			for _, o := range old {
				if text(o, "controllerName") == ClassController && reflect.DeepEqual(o["parentRef"], any(g.ref)) {
					conds, _, _ = unstructured.NestedSlice(o, "conditions")
				}
			}
			reason := "Accepted"
			if !x.accepted {
				reason = "NotAllowedByListeners"
			}
			conds = condition(conds, "Accepted", x.accepted, reason, x.message(), r.GetGeneration(), p.now())
			conds = condition(conds, "ResolvedRefs", true, "ResolvedRefs", "", r.GetGeneration(), p.now())
			all = append(all, map[string]any{"controllerName": ClassController, "parentRef": g.ref, "conditions": conds})
		}
		errs = append(errs, unstructured.SetNestedSlice(r.Object, all, "status", "parents"), p.patch(ctx, before, &r))
	}
	for _, c := range v.classes {
		before := c.DeepCopy()
		conds, _, _ := unstructured.NestedSlice(c.Object, "status", "conditions")
		errs = append(errs, unstructured.SetNestedSlice(c.Object, condition(conds, "Accepted", true, "Accepted", "", c.GetGeneration(), p.now()), "status", "conditions"), p.patch(ctx, before, &c))
	}
	for _, g := range v.gateways {
		before := g.DeepCopy()
		conds, _, _ := unstructured.NestedSlice(g.Object, "status", "conditions")
		conds = condition(conds, "Accepted", true, "Accepted", "", g.GetGeneration(), p.now())
		conds = condition(conds, "Programmed", true, "Programmed", "The policies on the firewall decide about ports and visitors", g.GetGeneration(), p.now())
		as := at[keyOf("Gateway", &g)]
		slices.Sort(as)
		addresses := []any{}
		for _, a := range slices.Compact(as) {
			addresses = append(addresses, map[string]any{"type": "IPAddress", "value": a})
		}
		errs = append(errs, unstructured.SetNestedSlice(g.Object, conds, "status", "conditions"), unstructured.SetNestedSlice(g.Object, addresses, "status", "addresses"), p.patch(ctx, before, &g))
	}
	if err := errors.Join(errs...); err != nil {
		return failed(reasonSources, "The firewall knows the services, but the status in the cluster cannot be written: %v", err)
	}
	return nil
}

func (p *Publisher) patch(ctx context.Context, before, after *unstructured.Unstructured) error {
	if reflect.DeepEqual(before.Object["status"], after.Object["status"]) {
		return nil
	}
	return client.IgnoreNotFound(p.Status().Patch(ctx, after, client.MergeFrom(before)))
}

// condition sets a condition in the form that the resources of the Gateway API have.
func condition(l []any, kind string, ok bool, reason, message string, generation int64, now time.Time) []any {
	var all []metav1.Condition
	for _, x := range l {
		m, _ := x.(map[string]any)
		at, _ := time.Parse(time.RFC3339, text(m, "lastTransitionTime"))
		g, _, _ := unstructured.NestedInt64(m, "observedGeneration")
		all = append(all, metav1.Condition{Type: text(m, "type"), Status: metav1.ConditionStatus(text(m, "status")), Reason: text(m, "reason"), Message: text(m, "message"), ObservedGeneration: g, LastTransitionTime: metav1.NewTime(at)})
	}
	s := metav1.ConditionFalse
	if ok {
		s = metav1.ConditionTrue
	}
	if len(message) > 1000 {
		message = strings.ToValidUTF8(message[:1000], "")
	}
	meta.SetStatusCondition(&all, metav1.Condition{Type: kind, Status: s, Reason: reason, Message: message, ObservedGeneration: generation, LastTransitionTime: metav1.NewTime(now)})
	out := []any{}
	for _, c := range all {
		out = append(out, map[string]any{"type": c.Type, "status": string(c.Status), "reason": c.Reason, "message": c.Message, "observedGeneration": c.ObservedGeneration,
			"lastTransitionTime": c.LastTransitionTime.UTC().Format(time.RFC3339)})
	}
	return out
}

// selects reports whether a selector, as it is in a Gateway, takes these labels.
func selects(m map[string]any, labels map[string]string) bool {
	var s metav1.LabelSelector
	if err := fromMap(m, &s); err != nil || m == nil {
		return false
	}
	sel, err := selector(&s)
	return err == nil && sel.Matches(labelSet(labels))
}
