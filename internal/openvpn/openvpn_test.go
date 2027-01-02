package openvpn

import (
	"bufio"
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const seed = "JBSWY3DPEHPK3PXP"

type nothing struct{}

func (nothing) Check(context.Context, render.Rendered) error       { return nil }
func (nothing) Rules(context.Context, render.Rendered) error       { return nil }
func (nothing) Apply(context.Context, render.Rendered) error       { return nil }
func (nothing) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (nothing) Elements(context.Context, string) ([]string, error) { return nil, nil }
func (nothing) UpdateSets(context.Context, string) error           { return nil }

func fixture(t *testing.T, change func(c *model.Config)) (*Manager, func() (model.Config, api.Interface)) {
	t.Helper()
	hash, err := passwd.Hash("the right password")
	if err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(t.TempDir(), nothing{}, func() model.Config {
		c := engine.FirstConfig([]string{"a0", "b0"})
		c.Users = append(c.Users, api.User{Name: "anna", Password: &hash}, api.User{Name: "bob", Password: &hash})
		c.Interfaces = append(c.Interfaces, api.Interface{Name: "ovpn", Type: api.InterfaceTypeOpenvpn, Mode: api.InterfaceModeStatic,
			Addresses: &[]string{"10.10.0.1/24", "fd00:10::1/64"}, Openvpn: &api.OpenvpnSettings{Clients: &[]api.OpenvpnClient{
				{Name: "laptop", User: model.Ptr("anna"), Certificate: model.Ptr("laptop-00"), Addresses: &[]string{"10.10.0.2", "fd00:10::2"}},
				{Name: "branch", Certificate: model.Ptr("branch-01"), Addresses: &[]string{"10.10.0.3"}, Networks: &[]string{"10.20.0.0/16", "fd00:20::/48"}},
				{Name: "off", Disabled: model.Ptr(true), Certificate: model.Ptr("off-02"), Addresses: &[]string{"10.10.0.4"}},
			}}})
		if change != nil {
			change(&c)
		}
		model.MakeSecrets(&c)
		return c
	})
	if err != nil {
		t.Fatal(err)
	}
	m := New(filepath.Join(t.TempDir(), "openvpn.json"), auth.New(e), e.View, nil)
	return m, func() (model.Config, api.Interface) {
		c := e.View()
		i, _ := model.FindInterface(c, "ovpn")
		return c, i
	}
}

func ask(m *Manager, now func() (model.Config, api.Interface), env ...string) error {
	in := map[string]string{"untrusted_ip": "198.51.100.9"}
	for _, x := range env {
		k, v, _ := strings.Cut(x, "=")
		in[k] = v
	}
	c, i := now()
	_, err := m.decide(c, i, in)
	return err
}

func TestWhoMayConnect(t *testing.T) {
	m, now := fixture(t, nil)
	right := "password=the right password"
	for _, bad := range [][]string{
		{"common_name=", right}, {"common_name=someone", "username=anna", right}, {"common_name=off-02"},
		{"common_name=laptop-00"}, {"common_name=laptop-00", "username=anna", "password=wrong"},
		{"common_name=laptop-00", "username=bob", right},                                                       // with the file of anna
		{"common_name=laptop-00", "session_state=Authenticated"},                                               // never signed in
		{"common_name=laptop-00", "username=anna", right, "session_state=Invalid"},                             // not a token of ours
		{"common_name=laptop-00", "username=anna", "password=CRV1::made-up::123456"}, {"username=anna", right}, // no question was asked
	} {
		if err := ask(m, now, bad...); err == nil {
			t.Errorf("%q may connect", bad)
		}
	}
	if err := ask(m, now, "common_name=branch-01"); err != nil {
		t.Error("a client of nobody needs only its file:", err)
	}
	if err := ask(m, now, "common_name=laptop-00", "username=anna", right); err != nil {
		t.Fatal(err)
	}
	if err := ask(m, now, "common_name=laptop-00", "session_state=Authenticated"); err != nil {
		t.Error("renewed keys asked for the password again:", err)
	}
	// After a restart of this program the sign-in still counts.
	again := New(m.File, m.Auth, m.Here, nil)
	if err := ask(again, now, "common_name=laptop-00", "session_state=Authenticated"); err != nil {
		t.Error(err)
	}
}

func TestRightToUseVPN(t *testing.T) {
	right := []string{"common_name=laptop-00", "username=anna", "password=the right password"}
	for want, access := range map[bool][]api.Access{false: {api.AccessPortal}, true: {api.AccessPortal, api.AccessVpn}} {
		m, now := fixture(t, func(c *model.Config) {
			c.Groups = append(c.Groups, api.Group{Name: "office", Members: &[]string{"anna"}, Access: &access})
		})
		if got := ask(m, now, right...) == nil; got != want {
			t.Errorf("with the rights %v: %v", access, got)
		}
	}
}

func TestSecondFactor(t *testing.T) {
	m, now := fixture(t, func(c *model.Config) {
		for n := range c.Users {
			if c.Users[n].Name == "anna" {
				c.Users[n].TwoFactor = model.Ptr(seed)
			}
		}
	})
	challenge := func() string {
		var r refusal
		err := ask(m, now, "common_name=laptop-00", "username=anna", "password=the right password")
		if !errors.As(err, &r) || !strings.HasPrefix(r.tell, "CRV1:R,E:") || strings.Contains(r.why, "password") {
			t.Fatalf("no question for the code: %v", err)
		}
		return strings.Split(r.tell, ":")[2]
	}
	id := challenge()
	if ask(m, now, "common_name=laptop-00", "username=anna", "password=CRV1::"+id+"::000000") == nil {
		t.Error("a wrong code")
	}
	good := passwd.Code(seed, time.Now())
	if ask(m, now, "common_name=laptop-00", "username=anna", "password=CRV1::"+id+"::"+good) == nil {
		t.Error("a question was answered twice")
	}
	if ask(m, now, "common_name=branch-01", "session_state=x") != nil {
		t.Error("a client of nobody")
	}
	if err := ask(m, now, "common_name=laptop-00", "username=anna", "password=CRV1::"+challenge()+"::"+good); err != nil {
		t.Error("the right code:", err)
	}
}

func TestReadPeers(t *testing.T) {
	got := readPeers([]string{
		"TITLE\tOpenVPN 2.6.14",
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher",
		"CLIENT_LIST\tlaptop-00\tudp4:198.51.100.9:40000\t10.10.0.2\tfd00:10::2\t100\t200\t2027-01-01\t1798750000\tUNDEF\t7\t0\tAES-256-GCM",
		"CLIENT_LIST\tUNDEF\t[::ffff:198.51.100.9]:40001\t\t\t1\t2\tx\t0\tUNDEF\t8\t1\t",
		"HEADER\tROUTING_TABLE\tVirtual Address", "CLIENT_LIST",
	})
	if len(got) < 2 || !got[0].connected || got[0].id != "7" || got[0].rx != 100 || got[0].tx != 200 || got[0].from != "198.51.100.9:40000" || got[1].connected || got[1].from != "198.51.100.9:40001" {
		t.Errorf("%+v", got)
	}
}

func TestClientLines(t *testing.T) {
	tun := &tunnel{}
	tun.state("1798750000,CONNECTED,SUCCESS,10.70.0.2,198.51.100.1,1194,,,fd00::2")
	tun.log("1798750000,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,route 10.20.0.0 255.255.0.0,route evil x,route-ipv6 fd00:5::/64,tun-mtu 1400,up /bin/evil,ifconfig 10.70.0.2 255.255.255.0'")
	if tun.line.four != "10.70.0.2" || tun.line.six != "fd00::2" || tun.line.server != "198.51.100.1:1194" || tun.mtu != 1400 ||
		!slices.Equal(tun.offered, []string{"0.0.0.0/0", "10.20.0.0/16", "fd00:5::/64"}) {
		t.Errorf("%+v %v %d", tun.line, tun.offered, tun.mtu)
	}
	tun.state("1,RECONNECTING,auth-failure,,")
	tun.state("2,WAIT,,,")
	if got := explain(tun.line); !strings.Contains(got, "refused the user name") {
		t.Error(got)
	}
}

// The address comes from the other side, so it must not touch networks of ours.
func TestAssignRefuses(t *testing.T) {
	_, now := fixture(t, nil)
	c, _ := now()
	i := api.Interface{Name: "prov"}
	for _, a := range []string{"10.10.0.77", "127.0.0.1", "224.0.0.1", "0.0.0.0", "169.254.1.1"} {
		if err := assign(t.Context(), c, i, line{four: a}, 0); err == nil || !strings.Contains(err.Error(), a) {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// What a client sends must never become a command of its own.
func TestAnswer(t *testing.T) {
	m, _ := fixture(t, nil)
	here, there := net.Pipe()
	con := &control{conn: here, answers: make(chan string, 4), done: make(chan struct{})}
	got := make(chan string, 20)
	go func() {
		in := bufio.NewScanner(there)
		for in.Scan() {
			got <- in.Text()
			if in.Text() == "END" || strings.HasPrefix(in.Text(), "client-deny") {
				con.answers <- "SUCCESS: done"
			}
		}
	}()
	tun := &tunnel{name: "ovpn", con: con, given: map[string]string{}}
	m.answer(tun, "CONNECT", "4", "1", map[string]string{"common_name": "branch-01"})
	for _, want := range []string{"client-auth 4 1", "ifconfig-push 10.10.0.3 255.255.255.0", "iroute 10.20.0.0 255.255.0.0", "iroute-ipv6 fd00:20::/48", "END"} {
		if l := <-got; l != want {
			t.Errorf("want %q, got %q", want, l)
		}
	}
	m.answer(tun, "CONNECT", "5", "1", map[string]string{"common_name": "x\"\nkill all", "username": "a\nkill all"})
	if l := <-got; l != `client-deny 5 1 "refused" "This file is not valid any more. Ask for a new one"` {
		t.Error(l)
	}
	if q := quote("a\"b\\\nkill"); q != `"a\"b\\kill"` {
		t.Error(q)
	}
}

func TestMissed(t *testing.T) {
	peers := []peer{{id: "1", certificate: "a", connected: true}, {id: "2", certificate: "b"}, {id: "3", certificate: "UNDEF"}, {id: "4", certificate: "c"}}
	x := &tunnel{asked: map[string]bool{}}
	if x.asking("4") != nil {
		t.Error("an answer without a service")
	}
	x.con = &control{}
	if x.asking("2") == nil {
		t.Error("no answer")
	}
	if got := x.missed(peers); !slices.Equal(got, []string{"4"}) {
		t.Errorf("ended %v", got)
	}
	// Later lists have only clients whose question arrived.
	x.asking("5")
	if got := x.missed(peers); len(got) != 0 {
		t.Errorf("ended %v", got)
	}
}
