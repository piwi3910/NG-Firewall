// Package kube keeps what the operators in Kubernetes clusters tell: services with
// their pods, and the websites that the clusters want to publish. Load balancers and
// reverse proxies follow it without a commit.
package kube

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// quiet is how long an operator can be silent before it counts as gone. It
	// speaks every minute.
	quiet = 3 * time.Minute
	// A cluster gets no more room than this, so it cannot use up the memory.
	maxServices, maxEndpoints, maxRoutes, maxCertificates = 5000, 50000, 2000, 500
)

// ErrNotFound is returned for a cluster that is not in the running configuration.
var ErrNotFound = errors.New("there is no such Kubernetes cluster in the running configuration, or it is turned off")

type state struct {
	Contents api.KubernetesContents `json:"contents"`
	Updated  time.Time              `json:"updated"`
}

// Manager is an engine.Follower and an engine.Filler.
type Manager struct {
	path string
	// Refill puts in force what changed. With tell, more than servers did.
	Refill func(ctx context.Context, tell bool) error
	// View is the running configuration.
	View func() model.Config

	turn sync.Mutex // one change after the other
	mu   sync.Mutex
	all  map[string]state
	now  func() time.Time
}

// New reads what was kept at path, so the websites work right after a restart.
func New(path string) *Manager {
	m := &Manager{path: path, now: time.Now}
	m.read()
	return m
}

func (m *Manager) read() {
	all := map[string]state{}
	if err := store.ReadJSON(m.path, &all); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("what Kubernetes clusters told is unreadable", "error", err)
		all = map[string]state{}
	}
	m.mu.Lock()
	m.all = all
	m.mu.Unlock()
}

// Reload takes over what the other member of a cluster of firewalls wrote.
func (m *Manager) Reload() {
	m.read()
	if err := m.Refill(context.Background(), true); err != nil {
		slog.Error("the services of Kubernetes clusters are not in force", "error", err)
	}
}

func (m *Manager) live() map[string]api.KubernetesContents {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]api.KubernetesContents{}
	for n, s := range m.all {
		out[n] = s.Contents
	}
	return out
}

// Fill is part of engine.Filler.
func (m *Manager) Fill(c model.Config) model.Config {
	if len(model.List(c.KubernetesClusters)) == 0 {
		return c
	}
	return model.FollowClusters(c, m.live())
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running forgets clusters that are gone. The secrets of a cluster must not stay.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	gone := false
	for n := range m.all {
		if _, ok := model.ClusterNamed(c, n); !ok {
			delete(m.all, n)
			gone = true
		}
	}
	if gone {
		m.save()
	}
}

// Rename moves what is known to clusters that have another name now.
func (m *Manager) Rename(entries []model.Renamed) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if model.Move(m.all, "kubernetesClusters", entries) {
		m.save()
	}
}

func (m *Manager) save() {
	var err error
	if len(m.all) == 0 {
		if err = os.Remove(m.path); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	} else {
		err = store.WriteJSON(m.path, m.all)
	}
	if err != nil {
		slog.Error("cannot keep what Kubernetes clusters told", "error", err)
	}
}

// Replace takes what runs in a cluster now. It reports whether websites or
// certificates changed, and the answer says what became of each website.
func (m *Manager) Replace(ctx context.Context, name string, in api.KubernetesContents) (api.KubernetesAnswer, bool, error) {
	m.turn.Lock()
	defer m.turn.Unlock()
	c := m.View()
	none := api.KubernetesAnswer{}
	k, ok := model.ClusterNamed(c, name)
	if !ok {
		return none, false, ErrNotFound
	}
	in, err := clean(in)
	if err != nil {
		return none, false, err
	}
	before := m.Fill(c)
	m.mu.Lock()
	old, had := m.all[name]
	m.all[name] = state{in, m.now()}
	same := had && reflect.DeepEqual(old.Contents, in)
	m.mu.Unlock()
	routes := !reflect.DeepEqual(old.Contents.Routes, in.Routes) || !reflect.DeepEqual(old.Contents.Certificates, in.Certificates)
	if !same {
		after := m.Fill(c)
		tell := !reflect.DeepEqual(before.ReverseProxies, after.ReverseProxies) || !reflect.DeepEqual(before.Certificates, after.Certificates) || !reflect.DeepEqual(before.Policies, after.Policies)
		// Most changes in a cluster are about services that nobody here uses.
		if tell || !reflect.DeepEqual(before.ServerPools, after.ServerPools) {
			if err := m.Refill(ctx, tell); err != nil {
				m.mu.Lock()
				if had {
					m.all[name] = old
				} else {
					delete(m.all, name)
				}
				m.mu.Unlock()
				if again := m.Refill(ctx, tell); again != nil {
					slog.Error("the services of a Kubernetes cluster are not in force", "cluster", name, "error", again)
				}
				return none, false, fmt.Errorf("the firewall cannot use this: %w", err)
			}
		}
		m.mu.Lock()
		m.save()
		m.mu.Unlock()
	}
	return api.KubernetesAnswer{Routes: model.ClusterRoutes(c, k, in)}, routes, nil
}

// Status tells about every cluster of c, and about the firewall itself.
func (m *Manager) Status(c model.Config) []api.KubernetesStatus {
	own := api.KubernetesStatus{Name: model.OwnCluster, Connected: true, Services: []api.KubernetesServiceStatus{}, Routes: []api.KubernetesRouteStatus{}}
	for _, x := range model.OwnServices(c) {
		own.Services = append(own.Services, api.KubernetesServiceStatus{Name: x.Name, Ports: []api.KubernetesPortStatus{}})
	}
	out := []api.KubernetesStatus{own}
	m.mu.Lock()
	all := map[string]state{}
	for n, s := range m.all {
		all[n] = s
	}
	m.mu.Unlock()
	for _, k := range model.List(c.KubernetesClusters) {
		s, heard := all[k.Name]
		x := api.KubernetesStatus{Name: k.Name, Services: []api.KubernetesServiceStatus{}, Routes: []api.KubernetesRouteStatus{}}
		if heard && !model.Bool(k.Disabled) {
			x.Updated, x.Operator = &s.Updated, s.Contents.Operator
			x.Connected = m.now().Sub(s.Updated) < quiet
			x.Routes = model.ClusterRoutes(c, k, s.Contents)
			left := map[string]bool{}
			for _, v := range s.Contents.Services {
				y := api.KubernetesServiceStatus{Namespace: &v.Namespace, Name: v.Name, Ports: []api.KubernetesPortStatus{}}
				for _, p := range v.Ports {
					reach := model.Reaches(v, p)
					y.Ports = append(y.Ports, api.KubernetesPortStatus{Name: p.Name, Port: p.Port, Ready: len(model.List(p.Endpoints)), Reach: &reach})
					for _, e := range model.List(p.Endpoints) {
						if n := model.Str(e.Node); n != "" && !model.InCluster(c, k, n) {
							left[n] = true
						}
					}
				}
				x.Services = append(x.Services, y)
			}
			if len(left) > 0 {
				x.LeftOut = model.Ptr(len(left))
			}
		}
		out = append(out, x)
	}
	return out
}

// clean checks and sorts what a cluster sent. Names end up in files of other
// programs, so nothing unusual passes. Sorted, the same contents are equal.
func clean(in api.KubernetesContents) (api.KubernetesContents, error) {
	routes, certs := model.List(in.Routes), model.List(in.Certificates)
	if len(in.Services) > maxServices || len(routes) > maxRoutes || len(certs) > maxCertificates {
		return in, fmt.Errorf("a cluster can have up to %d services, %d routes and %d certificates here. Let the operator watch fewer namespaces", maxServices, maxRoutes, maxCertificates)
	}
	out := api.KubernetesContents{Services: []api.KubernetesService{}}
	if v := model.Str(in.Operator); len(v) <= 64 {
		out.Operator = in.Operator
	}
	ends := 0
	for _, s := range in.Services {
		if !model.KubernetesName(s.Namespace) || !model.KubernetesName(s.Name) {
			return in, fmt.Errorf("%q in %q is not the name of a service", s.Name, s.Namespace)
		}
		s.Ports = slices.Clone(s.Ports)
		for i := range s.Ports {
			p := &s.Ports[i]
			if n := model.Str(p.Name); p.Port < 1 || p.Port > 65535 || n != "" && !model.KubernetesPortName(n) {
				return in, fmt.Errorf("the service %s has a port that is not valid", s.Name)
			}
			es := slices.Clone(model.List(p.Endpoints))
			ends += len(es)
			slices.SortFunc(es, func(a, b api.KubernetesEndpoint) int {
				return strings.Compare(fmt.Sprint(a.Address, " ", a.Port), fmt.Sprint(b.Address, " ", b.Port))
			})
			if p.Endpoints = nil; len(es) > 0 {
				p.Endpoints = &es
			}
		}
		as := slices.Sorted(slices.Values(model.List(s.Addresses)))
		if s.Addresses = nil; len(as) > 0 {
			s.Addresses = &as
		}
		out.Services = append(out.Services, s)
	}
	if ends > maxEndpoints {
		return in, fmt.Errorf("a cluster can have up to %d endpoints here. Let the operator watch fewer namespaces", maxEndpoints)
	}
	slices.SortStableFunc(out.Services, func(a, b api.KubernetesService) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	for _, r := range routes {
		if !model.KubernetesName(r.Namespace) || !model.KubernetesName(r.Name) || !model.KubernetesName(r.Service) || r.Kind != "Ingress" && r.Kind != "HTTPRoute" {
			return in, fmt.Errorf("%s %q in %q is not valid", r.Kind, r.Name, r.Namespace)
		}
	}
	if len(routes) > 0 {
		// The order stays: the operator puts the oldest first, which wins.
		out.Routes = &routes
	}
	for _, x := range certs {
		ns, name, ok := strings.Cut(x.Name, "/")
		if !ok || !model.KubernetesName(ns) || !model.KubernetesName(name) {
			return in, fmt.Errorf("%q is not the name of a certificate", x.Name)
		}
		// One bad secret must not take the other websites away.
		if _, err := model.Pair(x.Chain, x.Key); err != nil {
			slog.Warn("a certificate of a Kubernetes cluster is not usable", "certificate", x.Name, "error", err)
			continue
		}
		if out.Certificates == nil {
			out.Certificates = &[]api.KubernetesCertificate{}
		}
		*out.Certificates = append(*out.Certificates, x)
	}
	return out, nil
}
