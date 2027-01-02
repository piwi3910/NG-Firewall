package controller

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/operator/v1alpha1"
)

// wall is a firewall with a few objects.
type wall struct {
	*httptest.Server
	objects map[string]*api.ObjectStatus
	writes  []string
	ttl     int
	down    bool
	asked   int
}

func newWall(t *testing.T) *wall {
	w := &wall{objects: map[string]*api.ObjectStatus{
		"web":  {Name: "web", Type: "dynamic", Entries: []string{}},
		"nets": {Name: "nets", Type: "static", Entries: []string{"10.9.0.0/16"}, Count: 1},
	}}
	answer := func(rw http.ResponseWriter, code int, v any) {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(code)
		_ = json.NewEncoder(rw).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/objects", func(rw http.ResponseWriter, r *http.Request) {
		out := []api.ObjectStatus{}
		for _, o := range w.objects {
			out = append(out, *o)
		}
		answer(rw, 200, out)
	})
	mux.HandleFunc("PUT /api/v1/objects/{name}/entries", func(rw http.ResponseWriter, r *http.Request) {
		o := w.objects[r.PathValue("name")]
		if o == nil {
			answer(rw, 404, api.Error{Message: "There is no such object"})
			return
		}
		var c api.ObjectContents
		_ = json.NewDecoder(r.Body).Decode(&c)
		o.Entries, o.Count = c.Entries, len(c.Entries)
		w.ttl = 0
		if c.TtlMinutes != nil {
			w.ttl = *c.TtlMinutes
		}
		w.writes = append(w.writes, o.Name+"="+strings.Join(c.Entries, ","))
		answer(rw, 200, o)
	})
	w.Server = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.asked++
		switch {
		case w.down:
			answer(rw, 500, api.Error{Message: "broken"})
		case r.Header.Get("Authorization") != "Bearer good":
			answer(rw, 401, api.Error{Message: "Sign in first"})
		default:
			mux.ServeHTTP(rw, r)
		}
	}))
	t.Cleanup(w.Close)
	return w
}

type bench struct {
	*testing.T
	*Reconciler
	wall *wall
	dir  string
	time time.Time
}

func setup(t *testing.T, objs ...client.Object) *bench {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	b := &bench{T: t, wall: newWall(t), dir: t.TempDir(), time: time.Now()}
	b.secret("url", b.wall.URL)
	b.secret("token", "good\n")
	b.secret("ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.wall.Certificate().Raw})))
	b.Reconciler = &Reconciler{
		Client:   fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(&v1alpha1.FirewallObject{}).Build(),
		Firewall: &Firewall{Dir: b.dir},
		watch:    func(client.Object) error { return nil },
		now:      func() time.Time { return b.time },
		sent:     map[string]sent{},
		failed:   map[string]problem{},
	}
	return b
}

func (b *bench) secret(name, v string) {
	if err := os.WriteFile(filepath.Join(b.dir, name), []byte(v), 0o600); err != nil {
		b.Fatal(err)
	}
}

// step reconciles after some time and returns the reason in the status.
func (b *bench) step(name string, after time.Duration) string {
	b.Helper()
	b.time = b.time.Add(after)
	key := types.NamespacedName{Name: name}
	if _, err := b.Reconcile(context.Background(), reconcile.Request{NamespacedName: key}); err != nil {
		b.Fatal(err)
	}
	var o v1alpha1.FirewallObject
	if err := b.Get(context.Background(), key, &o); apierrors.IsNotFound(err) {
		return "gone"
	} else if err != nil {
		b.Fatal(err)
	}
	return meta.FindStatusCondition(o.Status.Conditions, "Ready").Reason
}

func (b *bench) wrote(want ...string) {
	b.Helper()
	if !slices.Equal(b.wall.writes, want) {
		b.Fatalf("the firewall got %q, want %q", b.wall.writes, want)
	}
	b.wall.writes = nil
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func object(name, target string, age time.Duration, s ...v1alpha1.Source) *v1alpha1.FirewallObject {
	return &v1alpha1.FirewallObject{
		ObjectMeta: metav1.ObjectMeta{Name: name, CreationTimestamp: metav1.NewTime(time.Now().Add(-age).Truncate(time.Second))},
		Spec:       v1alpha1.Spec{ObjectName: target, Sources: s},
	}
}

func pod(ns, name, ip, node string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: ip}}, HostIPs: []corev1.HostIP{{IP: node}}},
	}
}

func service(ns, name string, in ...corev1.LoadBalancerIngress) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.ServiceSpec{ClusterIPs: []string{"10.96.0.9"}, ExternalIPs: []string{"8.8.8.8"}},
		Status:     corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: in}},
	}
}

func TestResolve(t *testing.T) {
	web := map[string]string{"app": "web"}
	sel := &metav1.LabelSelector{MatchLabels: web}
	host := pod("shop", "host", "192.168.1.11", "192.168.1.11", web)
	host.Spec.HostNetwork = true
	done := pod("shop", "done", "10.0.0.77", "192.168.1.12", web)
	done.Status.Phase = corev1.PodSucceeded
	gw := gateway()
	gw.SetNamespace("shop")
	gw.SetName("gw")
	_ = unstructured.SetNestedSlice(gw.Object, []any{map[string]any{"type": "IPAddress", "value": "192.0.2.8"}, map[string]any{"type": "Hostname", "value": "gw.example.com"}}, "status", "addresses")
	b := setup(t,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"team": "a"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "other"}},
		pod("shop", "a", "10.0.0.5", "192.168.1.11", web), pod("shop", "b", "10.0.0.6", "192.168.1.12", web),
		pod("shop", "db", "10.0.0.9", "192.168.1.12", nil), pod("other", "c", "10.0.1.5", "192.168.1.13", web), host, done,
		service("shop", "front", corev1.LoadBalancerIngress{IP: "192.0.2.4"}, corev1.LoadBalancerIngress{Hostname: "lb.example.com"}),
		service("other", "bad", corev1.LoadBalancerIngress{IP: "127.0.0.1"}, corev1.LoadBalancerIngress{IP: "0.0.0.0"}),
		&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "i"}, Status: networkingv1.IngressStatus{LoadBalancer: networkingv1.IngressLoadBalancerStatus{Ingress: []networkingv1.IngressLoadBalancerIngress{{IP: "2001:db8::4"}}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1", Labels: web}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: "InternalIP", Address: "192.168.1.11"}, {Type: "ExternalIP", Address: "198.51.100.1"}, {Type: "Hostname", Address: "n1"}}}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n2"}, Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: "InternalIP", Address: "192.168.1.12"}}}},
		gw,
	)
	for _, c := range []struct {
		name, want string
		source     v1alpha1.Source
	}{
		{"pods of one namespace", "10.0.0.5-10.0.0.6", v1alpha1.Source{Pods: &v1alpha1.Pods{Selection: v1alpha1.Selection{Namespaces: []string{"shop"}, Selector: sel}}}},
		{"pods by namespace label", "10.0.0.5-10.0.0.6 10.0.0.9", v1alpha1.Source{Pods: &v1alpha1.Pods{Selection: v1alpha1.Selection{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}}}}}},
		{"no namespace has the label", "", v1alpha1.Source{Pods: &v1alpha1.Pods{Selection: v1alpha1.Selection{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "x"}}}}}},
		{"nodes of pods", "192.168.1.11-192.168.1.13", v1alpha1.Source{Pods: &v1alpha1.Pods{Selection: v1alpha1.Selection{Selector: sel}, Use: "NodeIP"}}},
		{"load balancers", "192.0.2.4", v1alpha1.Source{Services: &v1alpha1.Services{}}},
		{"cluster addresses", "10.96.0.9", v1alpha1.Source{Services: &v1alpha1.Services{Use: "ClusterIP"}}},
		{"ingresses", "2001:db8::4", v1alpha1.Source{Ingresses: &v1alpha1.Selection{}}},
		{"gateways", "192.0.2.8", v1alpha1.Source{Gateways: &v1alpha1.Selection{}}},
		{"nodes", "192.168.1.11-192.168.1.12", v1alpha1.Source{Nodes: &v1alpha1.Nodes{}}},
		{"external address of labelled nodes", "198.51.100.1", v1alpha1.Source{Nodes: &v1alpha1.Nodes{Selector: sel, Use: "ExternalIP"}}},
	} {
		f, err := resolve(context.Background(), b, object("x", "", 0, c.source))
		must(t, err)
		if got := strings.Join(f.entries(), " "); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	f, err := resolve(context.Background(), b, object("x", "", 0, v1alpha1.Source{Services: &v1alpha1.Services{}}, v1alpha1.Source{Gateways: &v1alpha1.Selection{}}))
	must(t, err)
	if !slices.Equal(f.names, []string{"gw.example.com", "lb.example.com"}) {
		t.Error("host names:", f.names)
	}
}

var pods = v1alpha1.Source{Pods: &v1alpha1.Pods{}}

func TestFollow(t *testing.T) {
	ctx := context.Background()
	b := setup(t, object("web", "", 0, pods), pod("a", "one", "10.0.0.1", "", nil))
	if got := b.step("web", 0); got != reasonSynced {
		t.Fatal(got)
	}
	b.wrote("web=10.0.0.1")
	// Nothing changed, so the firewall is not even asked.
	asked := b.wall.asked
	b.step("web", time.Second)
	if b.wall.asked != asked {
		t.Error("asked the firewall without a reason")
	}
	b.wrote()
	// Changes shortly after an update wait for each other.
	must(t, b.Create(ctx, pod("a", "two", "10.0.0.9", "", nil)))
	b.step("web", 0)
	b.wrote()
	b.step("web", gather)
	b.wrote("web=10.0.0.1,10.0.0.9")
	// Somebody else changed it on the firewall.
	b.wall.objects["web"].Entries = []string{"8.8.8.8", "10.0.0.9"}
	b.step("web", look)
	b.wrote("web=10.0.0.1,10.0.0.9")
	b.step("web", look)
	b.wrote()
	// A new operator finds everything in place.
	b.sent = map[string]sent{}
	b.step("web", time.Second)
	b.wrote()
	// Deleting empties it.
	var o v1alpha1.FirewallObject
	must(t, b.Get(ctx, types.NamespacedName{Name: "web"}, &o))
	must(t, b.Delete(ctx, &o))
	b.wall.down = true
	if got := b.step("web", 0); got != reasonRefused {
		t.Fatal("deleted without emptying the object:", got)
	}
	b.wall.down = false
	if got := b.step("web", retry); got != "gone" {
		t.Fatal(got)
	}
	b.wrote("web=")
}

func TestExpiry(t *testing.T) {
	o := object("web", "", 0, pods)
	o.Spec.ExpireAfterMinutes = 9
	b := setup(t, o, pod("a", "one", "10.0.0.1", "", nil))
	b.step("web", 0)
	b.wrote("web=10.0.0.1")
	b.step("web", 2*time.Minute)
	b.wrote()
	b.step("web", time.Minute)
	b.wrote("web=10.0.0.1")
	if b.wall.ttl != 9 {
		t.Error("ttl", b.wall.ttl)
	}
	// Taking the expiry away must reach the firewall too.
	must(t, b.Get(context.Background(), types.NamespacedName{Name: "web"}, o))
	o.Spec.ExpireAfterMinutes = 0
	must(t, b.Update(context.Background(), o))
	b.step("web", gather)
	b.wrote("web=10.0.0.1")
	if b.wall.ttl != 0 {
		t.Error("ttl", b.wall.ttl)
	}
}

func TestProblems(t *testing.T) {
	b := setup(t, object("web", "", time.Hour, pods), object("second", "web", 0, pods), object("nets", "", 0, pods), object("none", "", 0, pods),
		pod("a", "one", "10.0.0.1", "", nil))
	for name, want := range map[string]string{"second": reasonTaken, "nets": reasonNotDynamic, "none": reasonMissing, "web": reasonSynced} {
		if got := b.step(name, 0); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	b.wrote("web=10.0.0.1")
	b.secret("token", "bad")
	if got := b.step("web", look); got != reasonUnauthorized {
		t.Error(got)
	}
	// Changes in the cluster do not hammer a firewall that refuses.
	asked := b.wall.asked
	b.step("web", time.Second)
	if b.wall.asked != asked {
		t.Error("asked again right after a failure")
	}
	b.secret("token", "good")
	if got := b.step("web", retry); got != reasonSynced {
		t.Error("a new token does not work without a restart:", got)
	}
	b.secret("ca.crt", "")
	if got := b.step("web", look); got != reasonUnreachable {
		t.Error("trusted an unknown certificate:", got)
	}
	b.secret("url", "http://192.168.1.1")
	if got := b.step("web", look); got != reasonSettings {
		t.Error("sent a token without TLS:", got)
	}
	// The next one takes over when the first is gone.
	var o v1alpha1.FirewallObject
	must(t, b.Get(context.Background(), types.NamespacedName{Name: "web"}, &o))
	o.Finalizers = nil
	must(t, b.Update(context.Background(), &o))
	must(t, b.Delete(context.Background(), &o))
	b.secret("url", b.wall.URL)
	b.secret("ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.wall.Certificate().Raw})))
	if got := b.step("second", look); got != reasonSynced {
		t.Error("nobody took over:", got)
	}
}

// A firewall reports only the first ranges of a large object, so a change
// further on does not show.
func TestChangeBeyondTheReport(t *testing.T) {
	b := setup(t)
	want := []string{"10.0.0.1", "10.0.0.3", "10.0.0.5"}
	b.wall.objects["web"].Entries, b.wall.objects["web"].Count = want[:2], 3
	same, all, err := b.Firewall.holds(t.Context(), "web", want)
	if err != nil || !same || all {
		t.Error(same, all, err)
	}
	b.wall.objects["web"].Entries = want
	if same, all, err = b.Firewall.holds(t.Context(), "web", want); err != nil || !same || !all {
		t.Error(same, all, err)
	}
}

// An address without a port leads to the port of the API. The token never goes to
// another host.
func TestRedirects(t *testing.T) {
	w := newWall(t)
	to := ""
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, to+r.URL.RequestURI(), http.StatusPermanentRedirect)
	}))
	front.StartTLS() // with the same certificate, as on the firewall
	t.Cleanup(front.Close)
	dir := t.TempDir()
	for name, text := range map[string]string{"url": front.URL, "token": "good", "ca.crt": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.Certificate().Raw}))} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put := func() int {
		c, err := (&Firewall{Dir: dir}).connect()
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.ReplaceObjectWithResponse(t.Context(), "web", api.ObjectContents{Entries: []string{"10.0.0.1"}})
		if err != nil {
			t.Fatal(err)
		}
		return r.StatusCode()
	}
	to = w.URL
	if code := put(); code != 200 || len(w.writes) != 1 || w.writes[0] != "web=10.0.0.1" {
		t.Errorf("status %d, writes %v", code, w.writes)
	}
	to = strings.Replace(w.URL, "127.0.0.1", "localhost", 1)
	asked := w.asked
	if code := put(); code != 308 || w.asked != asked {
		t.Errorf("status %d, %d requests to another host", code, w.asked-asked)
	}
}
