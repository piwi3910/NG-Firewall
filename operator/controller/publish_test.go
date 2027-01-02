package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"encoding/pem"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func ptrTo[T any](v T) *T { return &v }

// resource reads a resource of the Gateway API from JSON.
func resource(t *testing.T, s string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := json.Unmarshal([]byte(s), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

type listener struct {
	*Publisher
	got     []api.KubernetesContents
	cluster string
	events  *record.FakeRecorder
	time    time.Time
}

// publisher talks to a firewall that accepts every route but those of evil.example.com.
func publisher(t *testing.T, objs ...client.Object) *listener {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	l := &listener{events: record.NewFakeRecorder(50), time: time.Now()}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		name := strings.TrimPrefix(r.URL.Path, "/api/v1/kubernetes/")
		if r.Method != http.MethodPut || name != "home" {
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(api.Error{Message: "no"})
			return
		}
		var in api.KubernetesContents
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		l.got = append(l.got, in)
		out := api.KubernetesAnswer{Routes: []api.KubernetesRouteStatus{}}
		if in.Routes != nil {
			for _, x := range *in.Routes {
				y := api.KubernetesRouteStatus{Kind: x.Kind, Namespace: x.Namespace, Name: x.Name, Host: x.Host, Path: x.Path, Service: x.Service}
				if value(x.Host) == "evil.example.com" {
					y.Message = ptrTo("not allowed")
				} else {
					y.Accepted, y.Addresses = true, &[]string{"203.0.113.2"}
				}
				out.Routes = append(out.Routes, y)
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	for n, v := range map[string]string{"url": srv.URL, "token": "good", "cluster": "home\n", "ca.crt": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))} {
		must(t, os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600))
	}
	status := []client.Object{&networkingv1.Ingress{}, one(routeKind), one(gatewayKind), one(classKind)}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(status...).Build()
	l.Publisher = &Publisher{Client: c, Secrets: c, Firewall: &Firewall{Dir: dir}, Class: "kuvryn-guard", Version: "1", Events: l.events}
	l.prepare()
	l.now = func() time.Time { return l.time }
	return l
}

func (l *listener) routes() []string {
	var out []string
	last := l.got[len(l.got)-1]
	if last.Routes != nil {
		for _, r := range *last.Routes {
			s := r.Name + " " + value(r.Host) + r.Path + " " + r.Service + ":" + value(r.Port)
			if r.Exact != nil {
				s += " exact"
			}
			if r.Certificate != nil {
				s += " " + *r.Certificate
			}
			out = append(out, s)
		}
	}
	return out
}

func slice(ns, service, port string, number int32, ready bool, node string, ips ...string) *discoveryv1.EndpointSlice {
	s := &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: service + "-" + port + "-" + ips[0], Labels: map[string]string{discoveryv1.LabelServiceName: service}},
		AddressType: discoveryv1.AddressTypeIPv4, Ports: []discoveryv1.EndpointPort{{Name: &port, Port: &number}}}
	for _, ip := range ips {
		s.Endpoints = append(s.Endpoints, discoveryv1.Endpoint{Addresses: []string{ip}, NodeName: &node, Conditions: discoveryv1.EndpointConditions{Ready: &ready}})
	}
	return s
}

func cluster() []client.Object {
	web := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"}, Spec: corev1.ServiceSpec{ExternalIPs: []string{"8.8.8.8"},
		Ports: []corev1.ServicePort{{Name: "http", Port: 80, NodePort: 30080}, {Name: "dns", Port: 53, Protocol: corev1.ProtocolUDP}}}}
	return []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"web": "yes"}}}, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "gw"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: "Hostname", Address: "n1"}, {Type: "InternalIP", Address: "192.168.1.11"}}}},
		web, slice("shop", "web", "http", 8080, true, "n1", "10.42.0.6", "10.42.0.5"), slice("shop", "web", "http", 8080, false, "n1", "10.42.0.9"),
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "tls"}, Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": []byte("CHAIN"), "tls.key": []byte("KEY")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "password"}, Data: map[string][]byte{"tls.crt": []byte("x"), "tls.key": []byte("SECRET")}},
	}
}

func ingress(name, class string, age time.Duration, tls string, hosts ...string) *networkingv1.Ingress {
	i := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, CreationTimestamp: metav1.NewTime(time.Now().Add(-age).Truncate(time.Second))}, Spec: networkingv1.IngressSpec{IngressClassName: &class}}
	if tls != "" {
		i.Spec.TLS = []networkingv1.IngressTLS{{Hosts: hosts, SecretName: tls}}
	}
	prefix, exact := networkingv1.PathTypePrefix, networkingv1.PathTypeExact
	to := networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{Name: "web", Port: networkingv1.ServiceBackendPort{Name: "http"}}}
	for _, h := range hosts {
		i.Spec.Rules = append(i.Spec.Rules, networkingv1.IngressRule{Host: h, IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{Paths: []networkingv1.HTTPIngressPath{
			{Path: "/", PathType: &prefix, Backend: to}, {Path: "/login", PathType: &exact, Backend: to}}}}})
	}
	return i
}

func TestPublishServicesAndIngresses(t *testing.T) {
	ctx := context.Background()
	p := publisher(t, append(cluster(), ingress("new", "kuvryn-guard", time.Hour, "tls", "shop.example.com"), ingress("old", "kuvryn-guard", 2*time.Hour, "password", "evil.example.com"), ingress("nginx", "nginx", 3*time.Hour, "", "other.example.com"))...)
	must(t, p.step(ctx, "home"))
	s := p.got[0].Services
	if len(s) != 1 || len(s[0].Ports) != 1 || s[0].Addresses != nil {
		t.Fatalf("services: %+v", s)
	}
	es := *s[0].Ports[0].Endpoints
	if len(es) != 2 || es[0].Address != "10.42.0.5" || es[0].Port != 8080 || value(es[0].Node) != "192.168.1.11" || *s[0].Ports[0].NodePort != 30080 {
		t.Errorf("endpoints: %+v", es)
	}
	want := []string{"old evil.example.com/ web:http", "old evil.example.com/login web:http exact", "new shop.example.com/ web:http shop/tls", "new shop.example.com/login web:http exact shop/tls"}
	if !slices.Equal(p.routes(), want) {
		t.Errorf("routes:\n%s", strings.Join(p.routes(), "\n"))
	}
	if c := p.got[0].Certificates; c == nil || len(*c) != 1 || (*c)[0].Key != "KEY" {
		t.Errorf("only the certificate should be sent: %+v", c)
	}
	at := func(name string) string {
		var i networkingv1.Ingress
		must(t, p.Get(ctx, types.NamespacedName{Namespace: "shop", Name: name}, &i))
		if l := i.Status.LoadBalancer.Ingress; len(l) == 1 {
			return l[0].IP
		}
		return ""
	}
	if at("new") != "203.0.113.2" || at("old") != "" || at("nginx") != "" {
		t.Errorf("addresses: %q %q %q", at("new"), at("old"), at("nginx"))
	}
	if e := <-p.events.Events; !strings.Contains(e, "NotPublished evil.example.com/: not allowed") {
		t.Error("event:", e)
	}

	// Nothing new costs nothing, but the firewall hears from the operator each minute.
	must(t, p.step(ctx, "home"))
	if len(p.got) != 1 {
		t.Error("told the same twice")
	}
	p.time = p.time.Add(speak)
	must(t, p.step(ctx, "home"))
	must(t, p.Create(ctx, slice("shop", "web", "http", 8080, true, "n1", "10.42.0.7")))
	must(t, p.step(ctx, "home"))
	if len(p.got) != 3 || len(*p.got[2].Services[0].Ports[0].Endpoints) != 3 {
		t.Errorf("a new pod is missing, or nobody spoke: %d", len(p.got))
	}
	if len(p.events.Events) != 0 {
		t.Error("the same event again:", <-p.events.Events)
	}
	if err := p.step(ctx, "away"); err != nil {
		t.Error("nothing changed, so there was no reason to ask:", err)
	}
	p.last = nil
	if err := p.step(ctx, "away"); err == nil || reasonOf(err) != reasonMissing || !strings.Contains(err.Error(), "set kubernetes-cluster away") {
		t.Error("an unknown cluster:", err)
	}
	p.Namespaces = []string{"gw"}
	must(t, p.step(ctx, "home"))
	if x := p.got[len(p.got)-1]; len(x.Services) != 0 || x.Routes != nil || x.Certificates != nil {
		t.Errorf("more than the namespace: %+v", x)
	}
}

func TestPublishHTTPRoutes(t *testing.T) {
	ctx := context.Background()
	route := func(name, ns, spec string) client.Object {
		return resource(t, `{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","metadata":{"name":"`+name+`","namespace":"`+ns+`"},"spec":{"parentRefs":[{"name":"fw","namespace":"gw"}],`+spec+`}}`)
	}
	rule := func(match, more string) string {
		return `"rules":[{"matches":[` + match + `],"backendRefs":[{"name":"web","port":80}]` + more + `}]`
	}
	p := publisher(t, append(cluster(),
		resource(t, `{"apiVersion":"gateway.networking.k8s.io/v1","kind":"GatewayClass","metadata":{"name":"kuvryn"},"spec":{"controllerName":"guard.kuvryn.io/gateway"}}`),
		resource(t, `{"apiVersion":"gateway.networking.k8s.io/v1","kind":"Gateway","metadata":{"name":"fw","namespace":"gw"},"spec":{"gatewayClassName":"kuvryn","listeners":[
			{"name":"web","protocol":"HTTPS","port":443,"hostname":"*.example.com","tls":{"certificateRefs":[{"name":"gone"}]},"allowedRoutes":{"namespaces":{"from":"Selector","selector":{"matchLabels":{"web":"yes"}}}}}]}}`),
		route("a", "shop", `"hostnames":["a.example.com","a.other.com"],`+rule(`{"path":{"type":"PathPrefix","value":"/x"}},{"path":{"type":"Exact","value":"/y"}}`, "")),
		route("any", "shop", rule(`{}`, "")),
		route("header", "shop", `"hostnames":["h.example.com"],`+rule(`{"headers":[{"name":"x","value":"y"}]}`, "")),
		route("filter", "shop", `"hostnames":["f.example.com"],`+rule(`{}`, `,"filters":[{"type":"URLRewrite"}]`)),
		route("stranger", "gw", `"hostnames":["s.example.com"],`+rule(`{}`, "")),
		route("wrong", "shop", `"hostnames":["a.other.com"],`+rule(`{}`, "")),
		route("split", "shop", `"hostnames":["d.example.com"],"rules":[{"backendRefs":[{"name":"web","port":80},{"name":"web2","port":80}]}]`),
	)...)
	must(t, p.step(ctx, "home"))
	want := []string{"a a.example.com/x web:80", "a a.example.com/y web:80 exact", "any *.example.com/ web:80"}
	if !slices.Equal(p.routes(), want) {
		t.Errorf("routes:\n%s", strings.Join(p.routes(), "\n"))
	}
	accepted := map[string]string{}
	for _, n := range []string{"shop/a", "shop/header", "shop/filter", "gw/stranger", "shop/wrong", "shop/split"} {
		ns, name, _ := strings.Cut(n, "/")
		r := one(routeKind)
		must(t, p.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, r))
		ps := objects(r.Object, "status", "parents")
		if len(ps) != 1 {
			t.Fatalf("%s: %v", n, r.Object["status"])
		}
		c := objects(ps[0], "conditions")[0]
		accepted[name] = text(c, "status") + " " + text(c, "message")
	}
	for name, want := range map[string]string{"a": "True", "header": "False Rule 1 looks at headers", "filter": "False Rule 1 has filters", "stranger": "False No listener", "wrong": "False The names", "split": "False Rule 1 needs one service"} {
		if !strings.HasPrefix(accepted[name], want) {
			t.Errorf("%s: %q, want %q", name, accepted[name], want)
		}
	}
	g := one(gatewayKind)
	must(t, p.Get(ctx, types.NamespacedName{Namespace: "gw", Name: "fw"}, g))
	if as := objects(g.Object, "status", "addresses"); len(as) != 1 || text(as[0], "value") != "203.0.113.2" {
		t.Errorf("the Gateway has the addresses %v", as)
	}
	// The same again writes nothing.
	version := g.GetResourceVersion()
	p.last = nil
	p.time = p.time.Add(time.Hour)
	must(t, p.step(ctx, "home"))
	must(t, p.Get(ctx, types.NamespacedName{Namespace: "gw", Name: "fw"}, g))
	if g.GetResourceVersion() != version {
		t.Error("the status was written without a reason")
	}
}
