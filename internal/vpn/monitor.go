package vpn

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/strongswan/govici/vici"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// A WireGuard peer with traffic repeats the handshake every two minutes.
	handshakeLife = 3 * time.Minute
	retryNames    = 30 * time.Second
)

// Monitor knows the state of the tunnels.
type Monitor struct {
	// Tell hears when a WireGuard peer comes or goes.
	Tell func(name, text string)
	here map[string]bool // whether a peer is connected, only used by Users

	// Openvpn adds the state of an OpenVPN tunnel.
	Openvpn func(c model.Config, i api.Interface, st *api.VpnStatus)

	// Vici is the control socket of strongSwan.
	Vici string
	// Tailscale is the control socket of tailscaled.
	Tailscale string
	// Zerotier is the directory of the ZeroTier service, and ZerotierURL answers
	// for it.
	Zerotier, ZerotierURL string
	// Pangolin is a file that exists while the tunnel to the Pangolin server works.
	Pangolin string

	mu     sync.Mutex
	looked map[string]time.Time // last lookup of each name
}

type wgPeer struct {
	endpoint  string
	networks  []string
	handshake time.Time
	rx, tx    int64
}

// parseDump reads the output of "wg show <interface> dump".
func parseDump(s string) (public string, peers map[string]wgPeer) {
	peers = map[string]wgPeer{}
	for n, l := range strings.Split(strings.TrimSpace(s), "\n") {
		f := strings.Split(l, "\t")
		if n == 0 {
			if len(f) > 1 {
				public = f[1]
			}
			continue
		}
		if len(f) < 8 {
			continue
		}
		var p wgPeer
		if f[2] != "(none)" {
			p.endpoint = f[2]
		}
		if f[3] != "(none)" {
			p.networks = strings.Split(f[3], ",")
		}
		if t, _ := strconv.ParseInt(f[4], 10, 64); t > 0 {
			p.handshake = time.Unix(t, 0)
		}
		p.rx, _ = strconv.ParseInt(f[5], 10, 64)
		p.tx, _ = strconv.ParseInt(f[6], 10, 64)
		peers[f[0]] = p
	}
	return public, peers
}

func dump(ctx context.Context, name string) (string, map[string]wgPeer, error) {
	b, err := exec.CommandContext(ctx, "wg", "show", name, "dump").Output()
	if err != nil {
		return "", nil, fmt.Errorf("the tunnel %s is not there", name)
	}
	pub, peers := parseDump(string(b))
	return pub, peers, nil
}

// Status describes all tunnels of c.
func (m *Monitor) Status(ctx context.Context, c model.Config) []api.VpnStatus {
	out := []api.VpnStatus{}
	var sas []sa
	var ipsecErr error
	if slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeIpsec }) {
		sas, ipsecErr = m.associations(ctx)
	}
	for _, i := range c.Interfaces {
		st := api.VpnStatus{Interface: i.Name, Type: string(i.Type), Peers: []api.VpnPeerStatus{}}
		switch i.Type {
		case api.InterfaceTypeWireguard:
			st.PublicKey = model.Ptr(model.WireguardPublic(model.Str(model.Wireguard(i).PrivateKey)))
			_, live, err := dump(ctx, i.Name)
			if err != nil {
				st.Error = model.Ptr(err.Error())
			}
			for _, p := range model.Peers(i) {
				if !model.MayConnect(c, p.Disabled, p.Expires, p.User) {
					continue
				}
				l := live[p.PublicKey]
				ps := api.VpnPeerStatus{Name: p.Name, User: p.User, Addresses: append([]string{}, model.List(p.Networks)...), RxBytes: l.rx, TxBytes: l.tx}
				if l.endpoint != "" {
					ps.Endpoint = &l.endpoint
				}
				if !l.handshake.IsZero() {
					ps.Since, ps.Connected = &l.handshake, time.Since(l.handshake) < handshakeLife
				}
				st.Peers = append(st.Peers, ps)
			}
		case api.InterfaceTypeIpsec:
			if ipsecErr != nil {
				st.Error = model.Ptr(ipsecErr.Error())
			}
			st.Peers = ipsecPeers(c, i, sas)
		case api.InterfaceTypeOpenvpn:
			if m.Openvpn != nil {
				m.Openvpn(c, i, &st)
			}
		case api.InterfaceTypeCloudflared:
			cloudflaredStatus(ctx, i, &st)
		case api.InterfaceTypeTailscale:
			m.tailscaleStatus(ctx, &st, model.Str(model.Tailscale(i).ServerUrl) != "")
		case api.InterfaceTypeZerotier:
			m.zerotierStatus(ctx, i, &st)
		case api.InterfaceTypePangolin:
			m.pangolinStatus(ctx, i, &st)
		case api.InterfaceTypeNgrok:
			ngrokStatus(ctx, i, &st)
		default:
			continue
		}
		out = append(out, st)
	}
	return out
}

// Users tells which user is behind which address inside the tunnels, for
// policies about users. All of them refuse packets with another source.
func (m *Monitor) Users(ctx context.Context, c model.Config) []identity.Entry {
	var out []identity.Entry
	if !slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool {
		return i.Type == api.InterfaceTypeWireguard || i.Type == api.InterfaceTypeIpsec || model.OpenvpnServes(i)
	}) {
		return nil
	}
	for _, t := range m.Status(ctx, c) {
		for _, p := range t.Peers {
			if t.Type == string(api.InterfaceTypeWireguard) && t.Error == nil {
				m.follow(t.Interface, p)
			}
			if model.Str(p.User) == "" {
				continue
			}
			for _, a := range p.Addresses {
				if addr, ok := single(a); ok {
					out = append(out, identity.Entry{Addr: addr, User: *p.User})
				}
			}
		}
	}
	return out
}

// follow tells when a WireGuard peer comes or goes, because the kernel does not.
func (m *Monitor) follow(tunnel string, p api.VpnPeerStatus) {
	k := tunnel + " " + p.Name
	before, known := m.here[k]
	if m.here == nil {
		m.here = map[string]bool{}
	}
	m.here[k] = p.Connected
	if m.Tell == nil || before == p.Connected || !known && !p.Connected {
		return
	}
	text := p.Name + " is no longer connected to " + tunnel
	if p.Connected {
		text = p.Name + " is connected to " + tunnel
		if p.Endpoint != nil {
			text += " from " + *p.Endpoint
		}
	}
	m.Tell(p.Name, text)
}

// single reads an address, or a network that has only one.
func single(s string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a, true
	}
	p, err := netip.ParsePrefix(s)
	return p.Addr(), err == nil && p.IsSingleIP()
}

// sa is one IPsec connection.
type sa struct {
	name, host, port, identity, state string
	id                                string
	inner                             []string
	since                             time.Duration
	rx, tx                            int64
	installed                         bool
	postQuantum                       bool
}

func text(m *vici.Message, key string) string { s, _ := m.Get(key).(string); return s }

func list(m *vici.Message, key string) []string { l, _ := m.Get(key).([]string); return l }

func number(m *vici.Message, key string) int64 {
	n, _ := strconv.ParseInt(text(m, key), 10, 64)
	return n
}

func (m *Monitor) associations(ctx context.Context) ([]sa, error) {
	s, err := vici.NewSession(vici.WithAddr("unix", m.Vici))
	if err != nil {
		return nil, fmt.Errorf("the IPsec service does not answer")
	}
	defer s.Close()
	return associations(ctx, s)
}

func associations(ctx context.Context, s *vici.Session) ([]sa, error) {
	var out []sa
	for msg, err := range s.CallStreaming(ctx, "list-sas", "list-sa", nil) {
		if err != nil {
			return nil, err
		}
		for _, name := range msg.Keys() {
			ike, ok := msg.Get(name).(*vici.Message)
			if !ok {
				continue
			}
			x := sa{name: name, id: text(ike, "uniqueid"), host: text(ike, "remote-host"), port: text(ike, "remote-port"), state: text(ike, "state"),
				identity: text(ike, "remote-eap-id"), inner: list(ike, "remote-vips"), since: time.Duration(number(ike, "established")) * time.Second}
			if x.identity == "" { // left out when it is the same
				x.identity = text(ike, "remote-id")
			}
			for n := 1; n <= 7; n++ { // additional key exchanges
				if strings.HasPrefix(text(ike, fmt.Sprintf("ake%d", n)), "ML_KEM") {
					x.postQuantum = true
				}
			}
			children, _ := ike.Get("child-sas").(*vici.Message)
			if children != nil {
				for _, k := range children.Keys() {
					ch, ok := children.Get(k).(*vici.Message)
					if !ok {
						continue
					}
					x.rx += number(ch, "bytes-in")
					x.tx += number(ch, "bytes-out")
					if text(ch, "state") == "INSTALLED" {
						x.installed = true
						if len(x.inner) == 0 {
							x.inner = list(ch, "remote-ts")
						}
					}
				}
			}
			out = append(out, x)
		}
	}
	return out, nil
}

func (x sa) status(name string) api.VpnPeerStatus {
	p := api.VpnPeerStatus{Name: name, Connected: x.installed && x.state == "ESTABLISHED", Addresses: append([]string{}, x.inner...), RxBytes: x.rx, TxBytes: x.tx}
	if x.host != "" && x.host != "%any" {
		p.Endpoint = model.Ptr(net.JoinHostPort(x.host, x.port))
	}
	if x.state == "ESTABLISHED" {
		p.PostQuantum = model.Ptr(x.postQuantum)
		p.Since = model.Ptr(time.Now().Add(-x.since))
	}
	return p
}

func ipsecPeers(c model.Config, i api.Interface, sas []sa) []api.VpnPeerStatus {
	out := []api.VpnPeerStatus{}
	if !model.ForUsers(i) {
		best := sa{}
		for _, x := range sas {
			if x.name == i.Name && (best.name == "" || !best.installed) {
				best = x
			}
		}
		name := model.Str(model.Ipsec(i).RemoteId)
		if name == "" {
			name = model.Str(model.Ipsec(i).RemoteAddress)
		}
		st := best.status(name)
		if len(st.Addresses) == 0 {
			st.Addresses = append([]string{}, model.List(model.Ipsec(i).RemoteNetworks)...)
		}
		return append(out, st)
	}
	for _, cl := range model.Clients(i) {
		if !model.MayConnect(c, cl.Disabled, cl.Expires, cl.User) {
			continue
		}
		found := false
		for _, x := range sas { // a client can be connected with several devices
			if x.name == i.Name && x.identity == cl.Name {
				st := x.status(cl.Name)
				st.User = cl.User
				out, found = append(out, st), true
			}
		}
		if !found {
			out = append(out, api.VpnPeerStatus{Name: cl.Name, User: cl.User, Addresses: []string{}})
		}
	}
	return out
}

// Follow gives WireGuard peers the current address of the name in their
// endpoint, while they are not connected.
func (m *Monitor) Follow(ctx context.Context, c model.Config) {
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeTailscale && model.Str(model.Tailscale(i).AuthKey) == "" {
			m.askToSignIn(ctx)
		}
		if i.Type != api.InterfaceTypeWireguard {
			continue
		}
		var live map[string]wgPeer
		for _, p := range model.Peers(i) {
			host, port, err := model.Endpoint(model.Str(p.Endpoint))
			if err != nil || !model.MayConnect(c, p.Disabled, p.Expires, p.User) {
				continue
			}
			if _, err := netip.ParseAddr(host); err == nil {
				continue
			}
			if live == nil {
				if _, live, err = dump(ctx, i.Name); err != nil {
					break
				}
			}
			l, there := live[p.PublicKey]
			if !there || (l.endpoint != "" && time.Since(l.handshake) < handshakeLife) || !m.due(i.Name+" "+p.PublicKey+" "+host) {
				continue
			}
			lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
			cancel()
			if err != nil || len(ips) == 0 {
				slog.Warn("cannot find the address of a WireGuard peer", "peer", p.Name, "name", host, "error", err)
				continue
			}
			at := netip.AddrPortFrom(ips[0].Unmap(), uint16(port)).String()
			if at == l.endpoint {
				continue
			}
			if out, err := exec.CommandContext(ctx, "wg", "set", i.Name, "peer", p.PublicKey, "endpoint", at).CombinedOutput(); err != nil {
				slog.Warn("cannot set the address of a WireGuard peer", "peer", p.Name, "error", err, "output", string(out))
			}
		}
	}
}

func (m *Monitor) due(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.looked == nil {
		m.looked = map[string]time.Time{}
	}
	if time.Since(m.looked[key]) < retryNames {
		return false
	}
	m.looked[key] = time.Now()
	return true
}

// Disconnect forgets the settings of the given connections and ends every IPsec
// connection that drop selects by its name and the name of the client.
func Disconnect(ctx context.Context, addr string, forget []string, drop func(name, client string) bool) error {
	s, err := vici.NewSession(vici.WithAddr("unix", addr))
	if err != nil {
		return fmt.Errorf("the IPsec service does not answer: %w", err)
	}
	defer s.Close()
	sas, err := associations(ctx, s)
	if err != nil {
		return err
	}
	// Forgotten first, so that nothing starts it again.
	for _, n := range forget {
		msg := vici.NewMessage()
		_ = msg.Set("name", n)
		if _, err := s.Call(ctx, "unload-conn", msg); err != nil {
			slog.Debug("no such IPsec connection", "name", n, "error", err)
		}
	}
	for _, x := range sas {
		if !drop(x.name, x.identity) {
			continue
		}
		msg := vici.NewMessage()
		// Without force it waits for an answer of a peer that may be gone.
		_, _, _ = msg.Set("ike-id", x.id), msg.Set("force", "yes"), msg.Set("timeout", "2000")
		if _, err := s.Call(ctx, "terminate", msg); err != nil {
			slog.Warn("ending an IPsec connection", "name", x.name, "error", err)
		}
	}
	return nil
}
