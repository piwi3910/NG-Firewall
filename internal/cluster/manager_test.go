package cluster

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

type machine struct {
	mu    sync.Mutex
	units []string
	last  render.Rendered
}

func (m *machine) Check(context.Context, render.Rendered) error { return nil }
func (m *machine) Apply(ctx context.Context, r render.Rendered) error {
	return m.ApplyFiles(ctx, r)
}
func (m *machine) Rules(context.Context, render.Rendered) error { return nil }
func (m *machine) ApplyFiles(_ context.Context, r render.Rendered) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.units, m.last = nil, r
	for _, u := range r.Units {
		m.units = append(m.units, u.Name)
	}
	return nil
}
func (m *machine) UpdateSets(context.Context, string) error           { return nil }
func (m *machine) Elements(context.Context, string) ([]string, error) { return nil, nil }

func (m *machine) runs(unit string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Contains(m.units, unit)
}

type box struct {
	*Manager
	t   *testing.T
	sys *machine
	dir string
}

// two makes the two members of a cluster that find each other on this machine.
func two(t *testing.T) (a, b *box) {
	t.Helper()
	var addrs [2]string
	var ls [2]net.Listener
	for i := range ls {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls[i], addrs[i] = l, l.Addr().String()
	}
	var boxes [2]*box
	for i := range boxes {
		dir := t.TempDir()
		m := New(dir, filepath.Join(dir, "run"), "test", filepath.Join(dir, "certificates"))
		m.address = func(i int) string { return addrs[i] }
		m.leases = filepath.Join(dir, "leases")
		sys := &machine{}
		e, err := engine.Open(dir, sys, func() model.Config {
			c := engine.FirstConfig([]string{"a0", "b0", "c0"})
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "dsl", Type: api.InterfaceTypePppoe, Parent: model.Ptr("a0"), Mode: api.InterfaceModeNone, Username: model.Ptr("u"), Password: model.Ptr("p")})
			c.Interfaces[0].Mode = api.InterfaceModeNone
			c.Interfaces[0].RequestPrefix, c.Interfaces[1].PrefixFrom = nil, nil
			c.Addresses = append(c.Addresses, api.Address{Name: "bad", Type: api.AddressTypeDynamic})
			return c
		}, m)
		if err != nil {
			t.Fatal(err)
		}
		m.Attach(e)
		id, err := m.id()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(m.run, 0o755); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		e.Start(ctx)
		stop := m.serve(ctx, ls[i], id)
		t.Cleanup(func() { stop(); cancel() })
		boxes[i] = &box{m, t, sys, dir}
	}
	a, b = boxes[0], boxes[1]
	if err := a.Create(context.Background(), "admin", "one", "c0"); err != nil {
		t.Fatal(err)
	}
	if running, _ := a.engine.Running(); model.Str(running.Cluster.Secret) != model.Str(a.engine.DraftConfig().Cluster.Secret) {
		t.Fatal("the next commit would change the secret, and the members would not know each other")
	}
	a.join(b, "two")
	return a, b
}

// join is what Join does, without the cable.
func (b *box) join(o *box, name string) {
	b.t.Helper()
	ctx := context.Background()
	if _, err := b.Invite(name); err != nil {
		b.t.Fatal(err)
	}
	secret := "secret"
	b.invite.secret = hash([]byte(secret))
	id, _ := o.id()
	bid, _ := b.id()
	c, err := o.client(0, bid.Fingerprint, nextProtoJoin)
	if err != nil {
		b.t.Fatal(err)
	}
	var in configuration
	if err := send(ctx, c, "POST", "/join", joinRequest{secret, "test", []string{"a0", "b0"}}, &in); err == nil || !strings.Contains(err.Error(), "c0") {
		b.t.Errorf("a firewall without the port c0 joined: %v", err)
	}
	if err := send(ctx, c, "POST", "/join", joinRequest{secret, "test", []string{"a0", "b0", "c0"}}, &in); err != nil {
		b.t.Fatal(err)
	}
	if err := send(ctx, c, "POST", "/join", joinRequest{secret, "test", []string{"a0", "b0", "c0"}}, nil); err == nil {
		b.t.Error("the code works twice")
	}
	if err := send(ctx, c, "GET", "/hello", nil, nil); err == nil {
		b.t.Error("joining gives access to more")
	}
	if _, err := o.engine.Change(ctx, "admin", "Joined", 0, func(c *model.Config) error { *c = model.Clone(in.Config); return nil }); err != nil {
		b.t.Fatal(err)
	}
	o.note(in.Stamp)
	if self, other := member(o.cluster(), id.Fingerprint); self != 1 || other != 0 {
		b.t.Fatal(self, other)
	}
}

// is lets the failover service say what this member does.
func (b *box) is(s State) {
	b.t.Helper()
	if err := store.WriteJSON(filepath.Join(b.run, stateFile), s); err != nil {
		b.t.Fatal(err)
	}
	b.stateAge = time.Time{}
	b.watch(context.Background())
}

func (b *box) name(host string) {
	b.t.Helper()
	if _, err := b.engine.Change(context.Background(), "admin", "Name "+host, 0, func(c *model.Config) error { c.System.Hostname = host; return nil }); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) want(host string) {
	b.t.Helper()
	if got := b.engine.View().System.Hostname; got != host {
		b.t.Errorf("the name is %s, want %s", got, host)
	}
}

func TestSameConfiguration(t *testing.T) {
	a, b := two(t)
	ctx := context.Background()
	b.name("from-b")
	b.talk(ctx)
	a.want("from-b")
	if _, v := a.engine.Running(); model.Str(v.Comment) != "two: Name from-b" {
		t.Error(*v.Comment)
	}
	a.name("from-a")
	a.talk(ctx)
	b.want("from-a")
	a.talk(ctx)
	b.talk(ctx)
	if s := a.Status(); !s.Members[0].InSync || !s.Members[1].InSync || *s.Self != "one" {
		t.Errorf("%+v", s)
	}
	// Passwords are not versioned, and still reach the other one.
	secret, err := passwd.Hash("another password")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.engine.EditUser("admin", func(u *api.User) error { u.Password = &secret; return nil }); err != nil {
		t.Fatal(err)
	}
	a.talk(ctx)
	if model.Str(b.engine.View().Users[0].Password) != secret {
		t.Error("the password did not arrive")
	}
}

func TestUnconfirmedStaysHere(t *testing.T) {
	a, b := two(t)
	ctx := context.Background()
	d := a.engine.Draft()
	d.Config.System.Hostname = "trial"
	d, err := a.engine.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.Commit(ctx, "admin", d.Revision, "", time.Minute); err != nil {
		t.Fatal(err)
	}
	a.talk(ctx)
	b.want("kvguard")
	if _, err := a.engine.Confirm(); err != nil {
		t.Fatal(err)
	}
	a.talk(ctx)
	b.want("trial")
}

func TestChangesOnBothSides(t *testing.T) {
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprint(extra), func(t *testing.T) {
			a, b := two(t)
			ctx := context.Background()
			var mu sync.Mutex
			told := 0
			events.Subscribe(func(e events.Event) {
				mu.Lock()
				defer mu.Unlock()
				if e.Kind == "cluster-conflict" {
					told++
				}
			})
			a.name("a1")
			b.name("b1")
			for i := range extra {
				// Each change counts when the members try to talk.
				b.applying.Lock()
				b.current()
				b.applying.Unlock()
				b.name(fmt.Sprint("b", i+2))
			}
			for range 2 {
				b.talk(ctx)
				a.talk(ctx)
			}
			want, n := "a1", 1
			if extra > 0 {
				want, n = "b2", 0
			}
			a.want(want)
			b.want(want)
			mu.Lock()
			defer mu.Unlock()
			if told != n {
				t.Errorf("told %d times", told)
			}
		})
	}
}

func TestOnlyOneLeads(t *testing.T) {
	a, b := two(t)
	ctx := context.Background()
	const pppoe = "kvguard-pppoe@dsl.service"
	if a.Leads() || a.sys.runs(pppoe) || b.sys.runs(pppoe) {
		t.Error("it works before the failover service said so")
	}
	a.is(State{Self: 0, Holds: []bool{true, true}, Serves: []string{"a0", "b0", "dsl"}, Other: true})
	b.is(State{Self: 1, Holds: []bool{false, false}, Serves: []string{}, Other: true})
	if !a.Leads() || !a.sys.runs(pppoe) || b.Leads() || b.sys.runs(pppoe) || !b.sys.runs(render.ClusterUnit) {
		t.Error("the wrong member works", a.sys.units, b.sys.units)
	}
	// Files go from the one that leads to the other, and not back.
	for x, text := range map[*box]string{a: "new", b: "old"} {
		if err := os.MkdirAll(x.certDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(x.certDir, "x.pem"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b.talk(ctx)
	a.talk(ctx)
	for _, x := range []*box{a, b} {
		if got, _ := os.ReadFile(filepath.Join(x.certDir, "x.pem")); string(got) != "new" {
			t.Errorf("the certificate is %q", got)
		}
	}
	for _, n := range []string{"certificates/../secret.key", "secret.key", "certificates/.x", "certificates/"} {
		if err := b.putFiles(map[string][]byte{n: nil}); err == nil {
			t.Errorf("%s was written", n)
		}
	}
	// Dynamic objects go both ways.
	if err := b.engine.Objects().Update("bad", []string{"192.0.2.9"}, nil, 0); err != nil {
		t.Fatal(err)
	}
	b.talk(ctx)
	if s := a.engine.Objects().Status("bad"); s[0].Count != 1 {
		t.Errorf("%+v", s)
	}
	// The other one takes over and knows the leases.
	now := time.Now().Unix()
	if err := os.WriteFile(a.leases, fmt.Appendf(nil, "%d aa:aa 192.168.1.5 phone *\n", now+100), 0o600); err != nil {
		t.Fatal(err)
	}
	b.talk(ctx)
	restarted := false
	b.Restart = func(context.Context) error { restarted = true; return nil }
	b.is(State{Self: 1, Holds: []bool{true, true}, Serves: []string{"a0", "b0", "dsl"}})
	got, _ := os.ReadFile(b.leases)
	if !restarted || !strings.Contains(string(got), "phone") || !b.Leads() || !b.sys.runs(pppoe) {
		t.Errorf("%v %q", restarted, got)
	}
}

func TestRemove(t *testing.T) {
	a, b := two(t)
	ctx := context.Background()
	if err := a.Leave(ctx, "admin"); err == nil {
		t.Error("ended a cluster that has two members")
	}
	if err := a.Remove(ctx, "admin", "two"); err != nil {
		t.Fatal(err)
	}
	if n := len(*b.engine.View().Cluster.Members); n != 1 {
		t.Error("the removed member does not know")
	}
	if s := b.Status(); s.Removed == nil || s.Self != nil {
		t.Errorf("%+v", s)
	}
	b.name("stranger")
	b.talk(ctx)
	if err := b.ask(ctx, 0, "PUT", "/standby", true, nil); err == nil {
		t.Error("a removed member still gives orders")
	}
	a.want("kvguard")
	for _, x := range []*box{a, b} {
		if err := x.Leave(ctx, "admin"); err != nil {
			t.Error(err)
		}
	}
	if _, err := a.Invite("x"); err == nil {
		t.Error("a code without a cluster")
	}
}

func TestMergeLeases(t *testing.T) {
	got := mergeLeases("100 aa 10.0.0.1 old *\n300 bb 10.0.0.2 b *\nduid 00:01\n", "200 cc 10.0.0.1 new *\n0 dd 10.0.0.2 ever *\n")
	if got != "200 cc 10.0.0.1 new *\n0 dd 10.0.0.2 ever *\n" {
		t.Errorf("%q", got)
	}
}

func TestFeaturesFollowTheWork(t *testing.T) {
	a, b := two(t)
	ctx := context.Background()
	_, err := a.engine.Change(ctx, "admin", "", 0, func(c *model.Config) error {
		c.Interfaces[0].Mode = api.InterfaceModeDhcp
		c.Interfaces = append(c.Interfaces,
			api.Interface{Name: "wg0", Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.8.0.1/24"}, Wireguard: &api.WireguardSettings{
				PrivateKey: model.Ptr("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="), ListenPort: model.Ptr(51820),
				Peers: &[]api.WireguardPeer{{Name: "site", PublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", Networks: &[]string{"10.9.0.0/16"}}}}},
			api.Interface{Name: "office", Type: api.InterfaceTypeIpsec, Mode: api.InterfaceModeNone, Ipsec: &api.IpsecSettings{
				RemoteAddress: model.Ptr("192.0.2.9"), PresharedKey: model.Ptr("not a real key, only a test"), RemoteNetworks: &[]string{"10.10.0.0/16"}}})
		c.DynamicDns = &[]api.DynamicDns{{Hostname: "home.example.com", Interface: "a0", Provider: "url", Url: model.Ptr("https://names.example.com/?ip=%i")}}
		c.Routing = &api.Routing{RouterId: model.Ptr("192.0.2.1"), Ospf: &api.Ospf{Interfaces: &[]api.OspfInterface{{Interface: "b0"}}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"a0", "b0", "dsl", "wg0", "office"}
	a.is(State{Self: 0, Holds: []bool{true, true}, Serves: all, Other: true})
	b.is(State{Self: 1, Holds: []bool{false, false}, Serves: []string{}, Other: true})
	a.talk(ctx)
	check := func(x *box, works bool) {
		t.Helper()
		x.sys.mu.Lock()
		r := x.sys.last
		x.sys.mu.Unlock()
		for _, u := range []string{render.IPsecUnit, render.FrrUnit} {
			if x.sys.runs(u) != works {
				t.Errorf("%s runs: %v", u, !works)
			}
		}
		if _, ok := r.Files[render.IPsecFile("office")]; ok != works || slices.Contains(r.VPN.IPsec, "office") != works {
			t.Errorf("the IPsec connection is there: %v", ok)
		}
		if f := r.Files[render.WireguardFile("wg0")].Content; strings.Contains(f, "[Peer]") != works || !strings.Contains(f, "PrivateKey") {
			t.Errorf("WireGuard has:\n%s", f)
		}
		if n := len(model.List(x.engine.Here().DynamicDns)) == 1; n != works || x.Active("wg0") != works || x.Active("") != works {
			t.Errorf("works for names on the internet: %v", n)
		}
	}
	check(a, true)
	check(b, false)
	if p, q := a.sys.last.Files[render.ClusterFile], b.sys.last.Files[render.ClusterFile]; p != q || !strings.Contains(p.Content, `"outside": true`) {
		t.Errorf("the members have different plans:\n%s\n%s", p.Content, q.Content)
	}
	if err := errors.Join(os.MkdirAll(filepath.Join(a.dir, "tailscale"), 0o700), os.MkdirAll(filepath.Join(a.dir, "decryption"), 0o700)); err != nil {
		t.Fatal(err)
	}
	took := 0
	b.Taken = map[string]func(){BastionFile: func() { took++ }}
	for _, f := range []string{BastionFile, TailscaleFile, DecryptFile} {
		if err := os.WriteFile(a.path(f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a.talk(ctx)
	a.talk(ctx)
	if got, _ := os.ReadFile(b.path(TailscaleFile)); string(got) != "{}" || took != 1 || b.files()[DecryptFile] == nil {
		t.Errorf("the other member got %q, and the keys of the bastion %d times", got, took)
	}
	b.is(State{Self: 1, Holds: []bool{true, true}, Serves: all})
	check(b, true)
}

func TestMayRestart(t *testing.T) {
	members := &[]api.ClusterMember{{Name: "one"}, {Name: "two"}}
	for name, x := range map[string]struct {
		m    *Manager
		want bool
	}{
		"no cluster":                     {&Manager{}, true},
		"the other is gone":              {&Manager{c: api.Cluster{Members: members}, state: &State{Holds: []bool{false, true}}}, false},
		"the second goes first":          {&Manager{c: api.Cluster{Members: members}, state: &State{Holds: []bool{false, true}, Other: true}, other: otherMember{last: time.Now()}}, true},
		"the first waits":                {&Manager{c: api.Cluster{Members: members}, state: &State{Holds: []bool{true, false}, Other: true}, other: otherMember{last: time.Now(), hello: hello{Software: "1.0.0"}}}, false},
		"the first waits for the trial":  {&Manager{c: api.Cluster{Members: members}, state: &State{Holds: []bool{true, false}, Other: true}, other: otherMember{last: time.Now(), hello: hello{Software: "1.0.1", Trial: true}}}, false},
		"the first follows":              {&Manager{c: api.Cluster{Members: members}, state: &State{Holds: []bool{true, false}, Other: true}, other: otherMember{last: time.Now(), hello: hello{Software: "1.0.1"}}}, true},
		"the other must not do the work": {&Manager{c: api.Cluster{Members: members}, state: &State{Holds: []bool{false, true}, Other: true, OtherStandby: true}, other: otherMember{last: time.Now()}}, false},
	} {
		if got := x.m.MayRestart("1.0.1"); got != x.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestErasedOnBoth(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	uuid := func(n string) *string { return model.Ptr("0000000" + n + "-0000-4000-8000-000000000000") }
	here := model.Config{Containers: &[]api.Container{{Name: "kept", Uuid: uuid("1")}, {Name: "erased", Uuid: uuid("2")}, {Name: "left", Uuid: uuid("3")}}}
	m.Erase([]engine.Gone{{UUID: *uuid("2"), Name: "elsewhere"}, {UUID: *uuid("3")}})
	m.Erase([]engine.Gone{{UUID: *uuid("2")}})
	if len(m.erased()) != 2 {
		t.Error(m.erased())
	}
	in := configuration{Config: model.Config{Containers: &[]api.Container{{Name: "left", Uuid: uuid("3")}}}, Erased: m.erased()}
	if l := follows(here, in); len(l) != 1 || l[0].Name != "erased" {
		t.Error(l)
	}
}
