package openvpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// every is how often the state is read, and with it how soon somebody who may not
// connect any more is out.
const every = 3 * time.Second

// Manager keeps a connection to each OpenVPN service.
type Manager struct {
	Auth *auth.Auth
	// Here is the configuration in force on this firewall.
	Here func() model.Config
	// Control tells where the service of an interface takes questions.
	Control func(name string) string
	// Tell hears who comes, goes or is refused.
	Tell func(name, text string)
	// File keeps who signed in while this program starts again.
	File string

	mu        sync.Mutex
	tunnels   map[string]*tunnel
	proofs    map[string]auth.Proof // by the name in the certificate
	questions map[string]question
}

// tunnel is what is known about one interface.
type tunnel struct {
	name string
	stop context.CancelFunc

	mu      sync.Mutex
	con     *control
	peers   []peer            // of a server
	given   map[string]string // settings by client ID
	asked   map[string]bool   // client IDs with an answer on its way, until the first list of peers
	here    map[string]bool   // who was connected last time
	started bool              // here is known
	line    line              // of a client
	offered []string
	mtu     int
	problem string
}

// line is the state of a client.
type line struct {
	state, why string
	since      time.Time
	four, six  string
	server     string
	rx, tx     int64
}

func (t *tunnel) control() *control {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.con
}

// New makes a manager that remembers who signed in.
func New(file string, a *auth.Auth, here func() model.Config, control func(string) string) *Manager {
	m := &Manager{Auth: a, Here: here, Control: control, File: file, tunnels: map[string]*tunnel{}, proofs: map[string]auth.Proof{}, questions: map[string]question{}}
	if err := store.ReadJSON(file, &m.proofs); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("people have to sign in to OpenVPN again", "error", err)
	}
	if m.proofs == nil {
		m.proofs = map[string]auth.Proof{}
	}
	return m
}

// save needs mu.
func (m *Manager) save() {
	b, err := json.Marshal(m.proofs)
	if err == nil {
		err = store.Write(m.File, b, 0o600)
	}
	if err != nil {
		slog.Error("the sign-ins to OpenVPN cannot be kept", "error", err)
	}
}

func (m *Manager) tell(name, text string) {
	if m.Tell != nil {
		m.Tell(name, text)
	}
}

func (m *Manager) find(name string) (model.Config, api.Interface, bool) {
	c := m.Here()
	i, ok := model.FindInterface(c, name)
	return c, i, ok && i.Type == api.InterfaceTypeOpenvpn && !model.InterfaceOff(c, name)
}

// Run follows the configuration until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		m.follow(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) follow(ctx context.Context) {
	c := m.Here()
	m.mu.Lock()
	defer m.mu.Unlock()
	valid := map[string]bool{}
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypeOpenvpn || model.InterfaceOff(c, i.Name) {
			continue
		}
		for _, cl := range model.OpenvpnClients(i) {
			valid[model.Str(cl.Certificate)] = true
		}
		if m.tunnels[i.Name] == nil {
			run, stop := context.WithCancel(ctx)
			t := &tunnel{name: i.Name, stop: stop, given: map[string]string{}, here: map[string]bool{}}
			m.tunnels[i.Name] = t
			go m.serve(run, t)
		}
	}
	for name, t := range m.tunnels {
		if i, ok := model.FindInterface(c, name); !ok || i.Type != api.InterfaceTypeOpenvpn || model.InterfaceOff(c, name) {
			t.stop()
			delete(m.tunnels, name)
		}
	}
	before := len(m.proofs)
	maps.DeleteFunc(m.proofs, func(k string, p auth.Proof) bool { _, ok := p.Caller(c); return !ok || !valid[k] })
	if len(m.proofs) != before {
		m.save()
	}
}

// serve keeps the connection to one service, which starts again at times.
func (m *Manager) serve(ctx context.Context, t *tunnel) {
	for ctx.Err() == nil {
		// Events come in several lines. Only one reader writes these.
		var event, id, key string
		env := map[string]string{}
		con, err := dial(ctx, m.Control(t.name), func(kind, text string) {
			switch kind {
			case "CLIENT":
				what, rest, _ := strings.Cut(text, ",")
				if what != "ENV" {
					event = what
					id, key, _ = strings.Cut(rest, ",")
					env = map[string]string{}
					return
				}
				if rest != "END" {
					k, v, _ := strings.Cut(rest, "=")
					env[k] = v
					return
				}
				if (event == "CONNECT" || event == "REAUTH") && number(id) && number(key) {
					// Checking a password takes a moment, and asks OpenVPN something.
					go m.answer(t, event, id, key, env)
				}
				event = ""
			case "STATE":
				t.state(text)
			case "LOG":
				t.log(text)
			}
		})
		if err != nil {
			t.mu.Lock()
			t.con, t.peers, t.problem = nil, nil, err.Error()
			if t.line.state == "CONNECTED" {
				t.line = line{}
			}
			t.mu.Unlock()
			wait(ctx, every)
			continue
		}
		t.mu.Lock()
		t.con, t.problem = con, ""
		t.given, t.asked = map[string]string{}, map[string]bool{}
		t.mu.Unlock()
		m.watch(ctx, t, con)
		con.conn.Close()
		<-con.done
	}
}

func number(s string) bool { _, err := strconv.ParseUint(s, 10, 64); return err == nil }

func wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// watch reads the state again and again until the service ends.
func (m *Manager) watch(ctx context.Context, t *tunnel, con *control) {
	first := true
	for ctx.Err() == nil {
		c, i, ok := m.find(t.name)
		if !ok {
			return
		}
		var err error
		if model.OpenvpnServes(i) {
			var l []string
			if l, err = con.ask("status 3", true); err == nil {
				peers := readPeers(l)
				for _, id := range t.missed(peers) {
					// It connects again at once, and then gets its answer.
					if _, err := con.ask("client-kill "+id, false); err != nil {
						slog.Debug("a waiting OpenVPN client is gone", "tunnel", t.name, "error", err)
					}
				}
				m.check(c, i, t, con, peers)
				m.note(i, t, peers)
			}
		} else {
			err = m.watchClient(ctx, c, i, t, con, first)
		}
		first = false
		if err != nil {
			return
		}
		select {
		case <-con.done:
			return
		case <-ctx.Done():
		case <-time.After(every):
		}
	}
}

// note keeps the state of a server and tells who came and went.
func (m *Manager) note(i api.Interface, t *tunnel, peers []peer) {
	t.mu.Lock()
	t.peers = peers
	now := map[string]bool{}
	from := map[string]string{}
	ids := map[string]bool{}
	for _, p := range peers {
		ids[p.id] = true
		if cl, ok := clientOf(i, p.certificate); ok && p.connected {
			now[cl.Name], from[cl.Name] = true, p.from
		}
	}
	// A client that is just connecting may not be in the list yet.
	before, known := t.here, t.started
	t.here, t.started = now, true
	if len(t.given) > 4*len(ids)+256 {
		maps.DeleteFunc(t.given, func(k, _ string) bool { return !ids[k] })
	}
	t.mu.Unlock()
	if !known {
		return // they were connected before this program started
	}
	for _, n := range slices.Sorted(maps.Keys(now)) {
		if !before[n] {
			m.tell(n, fmt.Sprintf("%s is connected to %s from %s", n, t.name, from[n]))
		}
	}
	for _, n := range slices.Sorted(maps.Keys(before)) {
		if !now[n] {
			m.tell(n, fmt.Sprintf("%s is no longer connected to %s", n, t.name))
		}
	}
}

// Status describes the tunnel of i.
func (m *Manager) Status(c model.Config, i api.Interface, st *api.VpnStatus) {
	m.mu.Lock()
	t := m.tunnels[i.Name]
	m.mu.Unlock()
	if t == nil {
		t = &tunnel{problem: errGone.Error()}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.problem != "" {
		st.Error = model.Ptr(t.problem)
	}
	if !model.OpenvpnServes(i) {
		t.clientStatus(i, st)
		return
	}
	for _, cl := range model.OpenvpnClients(i) {
		if !model.MayConnect(c, cl.Disabled, cl.Expires, cl.User) {
			continue
		}
		ps := api.VpnPeerStatus{Name: cl.Name, User: cl.User, Addresses: slices.Concat([]string{}, model.List(cl.Addresses), model.List(cl.Networks))}
		for _, p := range t.peers {
			if p.connected && p.certificate == model.Str(cl.Certificate) {
				ps.Connected, ps.Endpoint, ps.Since, ps.RxBytes, ps.TxBytes = true, model.Ptr(p.from), model.Ptr(p.since), p.rx, p.tx
			}
		}
		st.Peers = append(st.Peers, ps)
	}
}

func (t *tunnel) clientStatus(i api.Interface, st *api.VpnStatus) {
	s := model.Openvpn(i)
	l := t.line
	ps := api.VpnPeerStatus{Connected: l.state == "CONNECTED", Addresses: append([]string{}, model.List(s.RemoteNetworks)...), RxBytes: l.rx, TxBytes: l.tx}
	if x := model.List(s.Servers); len(x) > 0 {
		ps.Name = x[0]
	}
	if ps.Connected {
		ps.Endpoint, ps.Since = model.Ptr(l.server), model.Ptr(l.since)
		own := slices.DeleteFunc([]string{l.four, l.six}, func(a string) bool { return a == "" })
		st.Addresses = &own
		if len(t.offered) > 0 {
			st.Offered = model.Ptr(slices.Clone(t.offered))
		}
	} else if st.Error == nil {
		st.Error = model.Ptr(explain(l))
	}
	st.Peers = append(st.Peers, ps)
}

// explain says in words why a client is not connected.
func explain(l line) string {
	switch why := strings.ToLower(l.why); {
	case strings.Contains(why, "auth-failure") || strings.Contains(why, "auth_failed"):
		return "The server refused the user name, the password or the certificate"
	case strings.Contains(why, "tls-error") || strings.Contains(why, "tls_error"):
		return "No secure connection comes about. The server does not answer, or a certificate or the shared key does not fit"
	case strings.Contains(why, "ping-restart"), strings.Contains(why, "timeout"):
		return "The server stopped answering"
	case strings.Contains(why, "connection-reset"), strings.Contains(why, "refused"):
		return "The server refused the connection"
	}
	switch l.state {
	case "RESOLVE":
		return "Looking up the name of the server"
	case "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
		return "The server answers, and the connection is being set up"
	}
	return "Waiting for the server to answer"
}

// state reads a line such as
// 1700000000,CONNECTED,SUCCESS,10.10.0.2,198.51.100.1,1194,,,fd00::2
func (t *tunnel) state(s string) {
	f := strings.Split(s, ",")
	for len(f) < 9 {
		f = append(f, "")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if f[1] == "RECONNECTING" || f[1] == "EXITING" {
		t.line = line{state: f[1], why: f[2], rx: t.line.rx, tx: t.line.tx}
		return
	}
	t.line.state = f[1]
	if f[1] != "CONNECTED" {
		return // why it ended before is still worth knowing
	}
	n, _ := strconv.ParseInt(f[0], 10, 64)
	t.line.why, t.line.since = "", time.Unix(n, 0)
	addr := func(s string) string {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.Unmap().String()
		}
		return ""
	}
	t.line.four, t.line.six, t.line.server = addr(f[3]), addr(f[8]), ""
	if a := addr(f[4]); a != "" {
		t.line.server = net.JoinHostPort(a, f[5])
	}
}

// log looks for what the server sent, in a line such as
// 1700000000,,PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.0.0,...'
func (t *tunnel) log(s string) {
	_, s, ok := strings.Cut(s, "'PUSH_REPLY,")
	if !ok {
		return
	}
	s, _, _ = strings.Cut(s, "'")
	var offered []string
	mtu := 0
	for x := range strings.SplitSeq(s, ",") {
		w := strings.Fields(x)
		if len(w) < 2 || len(offered) >= 100 {
			continue
		}
		switch w[0] {
		case "redirect-gateway":
			offered = append(offered, "0.0.0.0/0")
		case "route":
			a, err := netip.ParseAddr(w[1])
			bits := 32
			if len(w) > 2 {
				if m := net.ParseIP(w[2]).To4(); m != nil {
					bits, _ = net.IPMask(m).Size()
				}
			}
			if err == nil && a.Is4() {
				offered = append(offered, netip.PrefixFrom(a, bits).Masked().String())
			}
		case "route-ipv6":
			if p, err := netip.ParsePrefix(w[1]); err == nil {
				offered = append(offered, p.Masked().String())
			}
		case "tun-mtu":
			mtu, _ = strconv.Atoi(w[1])
		}
	}
	slices.Sort(offered)
	t.mu.Lock()
	t.offered, t.mtu = slices.Compact(offered), mtu
	t.mu.Unlock()
}

// watchClient reads the state of a client and gives the interface its address.
func (m *Manager) watchClient(ctx context.Context, c model.Config, i api.Interface, t *tunnel, con *control, first bool) error {
	if first {
		if _, err := con.ask("state on", false); err != nil {
			return err
		}
		if _, err := con.ask("log on", false); err != nil {
			return err
		}
		if l, err := con.ask("log all", true); err == nil { // from before we asked
			for _, x := range l {
				t.log(x)
			}
		}
		l, err := con.ask("state", true)
		if err != nil {
			return err
		}
		for _, x := range l {
			t.state(x)
		}
	}
	l, err := con.ask("status 3", true)
	if err != nil {
		return err
	}
	t.mu.Lock()
	for _, x := range l {
		k, v, _ := strings.Cut(strings.ReplaceAll(x, "\t", ","), ",")
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "TUN/TAP read bytes": // what goes into the tunnel
			t.line.tx = n
		case "TUN/TAP write bytes":
			t.line.rx = n
		}
	}
	now, mtu := t.line, t.mtu
	up, before, known := now.state == "CONNECTED", t.here[t.name], t.started
	t.here[t.name], t.started = up, true
	t.mu.Unlock()
	if known && up != before {
		if up {
			m.tell(t.name, fmt.Sprintf("%s is connected to the server %s", t.name, now.server))
		} else {
			m.tell(t.name, fmt.Sprintf("%s is no longer connected to its server", t.name))
		}
	}
	if !up {
		return nil
	}
	problem := ""
	if err := assign(ctx, c, i, now, mtu); err != nil {
		problem = err.Error()
	}
	t.mu.Lock()
	t.problem = problem
	t.mu.Unlock()
	return nil
}

// assign gives the interface the addresses that the server assigned, each without a
// network, so that a server cannot take over a network of ours.
func assign(ctx context.Context, c model.Config, i api.Interface, l line, mtu int) error {
	var want []string
	for _, x := range []string{l.four, l.six} {
		a, err := netip.ParseAddr(x)
		if err != nil {
			continue
		}
		if a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalUnicast() {
			return fmt.Errorf("the server assigned %s, which is not an address for a tunnel", a)
		}
		for _, o := range c.Interfaces {
			for _, y := range model.List(o.Addresses) {
				if n, err := netip.ParsePrefix(y); err == nil && o.Name != i.Name && n.Contains(a) {
					return fmt.Errorf("the server assigned %s, which is in the network of %s. One of them has to change", a, o.Name)
				}
			}
		}
		want = append(want, netip.PrefixFrom(a, a.BitLen()).String())
	}
	link, err := net.InterfaceByName(i.Name)
	if err != nil {
		return fmt.Errorf("the interface %s is not there", i.Name)
	}
	if i.Mtu == nil && mtu >= 1280 && mtu < link.MTU {
		if err := ip(ctx, "link", "set", "dev", i.Name, "mtu", strconv.Itoa(mtu)); err != nil {
			return err
		}
	}
	have, err := link.Addrs()
	if err != nil {
		return err
	}
	for _, a := range have {
		n, err := netip.ParsePrefix(a.String())
		if err == nil && !n.Addr().IsLinkLocalUnicast() && !slices.Contains(want, n.String()) {
			if err := ip(ctx, "address", "del", n.String(), "dev", i.Name); err != nil {
				return err
			}
		}
	}
	for _, w := range want {
		if !slices.ContainsFunc(have, func(a net.Addr) bool { return a.String() == w }) {
			if err := ip(ctx, "address", "replace", w, "dev", i.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

func ip(ctx context.Context, args ...string) error {
	if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}
