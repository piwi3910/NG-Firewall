package kube

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// system remembers the file of the proxy.
type system struct {
	proxy  string
	writes int
	refuse string // a configuration of the proxy with this is not valid
}

func (s *system) Check(_ context.Context, r render.Rendered) error {
	if s.refuse != "" && strings.Contains(r.Files[render.ProxyFile].Content, s.refuse) {
		return errors.New("the proxy says no")
	}
	return nil
}
func (s *system) Apply(ctx context.Context, r render.Rendered) error { return s.ApplyFiles(ctx, r) }
func (s *system) Rules(context.Context, render.Rendered) error       { return nil }
func (s *system) UpdateSets(context.Context, string) error           { return nil }
func (s *system) Elements(context.Context, string) ([]string, error) { return nil, nil }
func (s *system) ApplyFiles(_ context.Context, r render.Rendered) error {
	s.proxy = r.Files[render.ProxyFile].Content
	s.writes++
	return nil
}

func first() model.Config {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "wan", Type: "ethernet", Mode: "static", Addresses: &[]string{"203.0.113.2/24"}}, {Name: "lan", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.168.1.1/24"}}},
		Zones:      []api.Zone{{Name: "outside", Interfaces: []string{"wan"}}, {Name: "inside", Interfaces: []string{"lan"}}},
		Policies: []api.Policy{
			{Name: "web", From: "outside", Action: "allow", Services: &[]string{"http"}, SendTo: &api.SendTo{Pool: model.Ptr("web"), Mode: model.Ptr(api.SendToModeHttp), HostNames: &[]string{"web.example.com"}}},
			{Name: "apps", From: "outside", Action: "allow", Services: &[]string{"http"}, SendTo: &api.SendTo{ReverseProxy: model.Ptr("apps")}},
		},
		KubernetesClusters: &[]api.KubernetesCluster{{Name: "home", Zone: "inside"}},
		ServerPools:        &[]api.ServerPool{{Name: "web", Servers: []api.PublishedServer{}, Kubernetes: &api.KubernetesBackend{Cluster: model.Ptr("home"), Service: model.Ptr("web")}}},
		ReverseProxies:     &[]api.ReverseProxy{{Name: "apps", Cluster: model.Ptr("home"), Mode: model.Ptr(api.ReverseProxyModeHttp), HostNames: &[]string{"*.apps.example.com"}}},
	}
	model.Normalize(&c)
	return c
}

func told(ips ...string) api.KubernetesContents {
	es := []api.KubernetesEndpoint{}
	for _, ip := range ips {
		es = append(es, api.KubernetesEndpoint{Address: ip, Port: 8080})
	}
	return api.KubernetesContents{Services: []api.KubernetesService{{Namespace: "default", Name: "web", Ports: []api.KubernetesPort{{Port: 80, Endpoints: &es}}}}}
}

func TestFollowsAClusterWithoutCommit(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	path := filepath.Join(dir, "kubernetes.json")
	start := func() (*Manager, *engine.Engine, *system) {
		sys, m := &system{}, New(path)
		e, err := engine.Open(dir, sys, first, m)
		if err != nil {
			t.Fatal(err)
		}
		m.Refill, m.View = e.Refill, e.View
		e.OnRename(m.Rename)
		e.Start(ctx)
		return m, e, sys
	}
	m, e, sys := start()
	send := func(in api.KubernetesContents) api.KubernetesAnswer {
		t.Helper()
		a, _, err := m.Replace(ctx, "home", in)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if !strings.Contains(sys.proxy, "backend svc_web\n") || strings.Contains(sys.proxy, "10.42.") {
		t.Fatalf("before the operator speaks:\n%s", sys.proxy)
	}
	_, version := e.Running()
	send(told("10.42.0.6", "10.42.0.5"))
	if !strings.Contains(sys.proxy, "server k-10-42-0-5-8080 10.42.0.5:8080") || !strings.Contains(sys.proxy, "10.42.0.6:8080") {
		t.Fatalf("the pods are missing:\n%s", sys.proxy)
	}
	// The same in another order, and a service that nobody uses, change nothing.
	n := sys.writes
	send(told("10.42.0.5", "10.42.0.6"))
	more := told("10.42.0.5", "10.42.0.6")
	more.Services = append(more.Services, api.KubernetesService{Namespace: "other", Name: "db", Ports: []api.KubernetesPort{{Port: 5432}}})
	send(more)
	if sys.writes != n {
		t.Error("the proxy was written without a reason")
	}
	with := told("10.42.0.5")
	with.Routes = &[]api.KubernetesRoute{{Kind: "Ingress", Namespace: "default", Name: "i", Host: model.Ptr("shop.apps.example.com"), Path: "/", Service: "web"}}
	if a := send(with); len(a.Routes) != 1 || !a.Routes[0].Accepted || a.Routes[0].Message != nil {
		t.Errorf("the answer: %+v", a)
	}
	if !strings.Contains(sys.proxy, "shop.apps.example.com") {
		t.Errorf("the website is missing:\n%s", sys.proxy)
	}
	if _, v := e.Running(); v.Version != version.Version {
		t.Error("this made a version")
	}

	// A refused change leaves what worked.
	sys.refuse = "10.42.0.66"
	good := sys.proxy
	if _, _, err := m.Replace(ctx, "home", told("10.42.0.66")); err == nil {
		t.Error("the proxy refused, but nobody was told")
	}
	if sys.proxy != good {
		t.Error("a refused change is in force")
	}
	sys.refuse = ""

	// A restart knows the pods right away.
	m, e, sys = start()
	if sys.proxy != good {
		t.Error("the websites are gone after a restart")
	}
	if s := m.Status(e.View()); len(s) != 2 || !s[1].Connected || len(s[1].Services) != 1 || s[1].Services[0].Ports[0].Ready != 1 || !s[1].Routes[0].Accepted {
		t.Errorf("status: %+v", s)
	}
	m.now = func() time.Time { return time.Now().Add(quiet) }
	if m.Status(e.View())[1].Connected {
		t.Error("a silent operator counts as connected")
	}

	for name, in := range map[string]api.KubernetesContents{
		"a name with a line break": {Services: []api.KubernetesService{{Namespace: "default", Name: "web\nserver x 1.2.3.4:1"}}},
		"a port that is none":      {Services: []api.KubernetesService{{Namespace: "default", Name: "web", Ports: []api.KubernetesPort{{Port: 70000}}}}},
		"an unknown kind":          {Routes: &[]api.KubernetesRoute{{Kind: "x", Namespace: "a", Name: "b", Service: "c"}}},
	} {
		if _, _, err := m.Replace(ctx, "home", in); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, _, err := m.Replace(ctx, "away", told()); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown cluster: %v", err)
	}
}
