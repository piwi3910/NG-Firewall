package openvpn

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// questionLife is how long somebody has to enter the code of the second factor.
const questionLife = 3 * time.Minute

// question is a sign-in with the right password that still needs a code.
type question struct {
	certificate string
	login       auth.Login
	until       time.Time
}

// peer is a connection to a server.
type peer struct {
	id, certificate string
	from            string
	four, six       string
	since           time.Time
	rx, tx          int64
	connected       bool
}

// again makes the program forget what it has and ask for the password.
const again = "SESSION:Sign in again"

// refusal says why a client may not connect. The client sees only tell.
type refusal struct{ why, tell string }

func (r refusal) Error() string { return r.why }

func clientOf(i api.Interface, certificate string) (api.OpenvpnClient, bool) {
	n := slices.IndexFunc(model.OpenvpnClients(i), func(c api.OpenvpnClient) bool {
		return certificate != "" && model.Str(c.Certificate) == certificate
	})
	if n < 0 {
		return api.OpenvpnClient{}, false
	}
	return model.OpenvpnClients(i)[n], true
}

// decide says whether somebody may connect, or may stay connected when the keys are
// renewed. OpenVPN has checked that the certificate is one of ours.
func (m *Manager) decide(c model.Config, i api.Interface, env map[string]string) (api.OpenvpnClient, error) {
	cl, ok := clientOf(i, env["common_name"])
	if !ok {
		return cl, refusal{"its file is not valid any more", "This file is not valid any more. Ask for a new one"}
	}
	if !model.MayConnect(c, cl.Disabled, cl.Expires, cl.User) {
		return cl, refusal{"it is turned off or has expired", "You may not connect"}
	}
	if !model.OpenvpnPassword(model.Openvpn(i), cl) {
		return cl, nil
	}
	if s := env["session_state"]; s != "" && s != "Initial" {
		// The token that OpenVPN gave the client after the password.
		if s == "Authenticated" && m.signedIn(c, cl) {
			return cl, nil
		}
		return cl, refusal{"the sign-in is over", again}
	}
	from := ""
	for _, k := range []string{"untrusted_ip", "untrusted_ip6", "trusted_ip", "trusted_ip6"} {
		if a, err := netip.ParseAddr(env[k]); err == nil && from == "" {
			from = a.Unmap().String()
		}
	}
	l, err := m.login(from, env["username"], env["password"], cl)
	if err != nil {
		return cl, err
	}
	// Only now it is known which groups an outside service gives.
	if !model.MayUse(c, l.User, l.Groups, api.AccessVpn) {
		return cl, refusal{"its user may not use a VPN", "You may not connect"}
	}
	m.mu.Lock()
	m.proofs[*cl.Certificate] = m.Auth.Prove(l)
	m.save()
	m.mu.Unlock()
	return cl, nil
}

// login checks a password, or the code that somebody enters after it.
func (m *Manager) login(from, name, password string, cl api.OpenvpnClient) (auth.Login, error) {
	wrong := refusal{"the user name, password or code is not correct", "The user name, password or code is not correct"}
	if rest, ok := strings.CutPrefix(password, "CRV1::"); ok {
		id, code, _ := strings.Cut(rest, "::")
		m.mu.Lock()
		q, known := m.questions[id]
		delete(m.questions, id)
		m.mu.Unlock()
		if !known || time.Now().After(q.until) || q.certificate != *cl.Certificate {
			return auth.Login{}, wrong
		}
		if code = strings.TrimSpace(code); code == "" {
			return auth.Login{}, wrong
		}
		if err := m.Auth.CheckSecond(from, q.login.User, code); err != nil {
			return auth.Login{}, refusal{err.Error(), wrong.tell}
		}
		return q.login, nil
	}
	l, err := m.Auth.Check(from, name, password, "")
	if err != nil && !errors.Is(err, auth.ErrCodeNeeded) {
		tell := wrong.tell
		if errors.Is(err, auth.ErrBlocked) {
			tell = "Too many failed attempts. Try again in a few minutes"
		}
		return l, refusal{err.Error(), tell}
	}
	// The file and the password must belong to the same person.
	if l.User != *cl.User {
		return l, refusal{"somebody else signed in with this file", wrong.tell}
	}
	if err == nil {
		return l, nil
	}
	id := rand.Text()
	m.mu.Lock()
	for k, q := range m.questions {
		if time.Now().After(q.until) {
			delete(m.questions, k)
		}
	}
	m.questions[id] = question{certificate: *cl.Certificate, login: l, until: time.Now().Add(questionLife)}
	m.mu.Unlock()
	return l, refusal{"", fmt.Sprintf("CRV1:R,E:%s:%s:Enter the code from your authenticator app", id, base64.StdEncoding.EncodeToString([]byte(name)))}
}

// signedIn says whether the last sign-in of cl still counts.
func (m *Manager) signedIn(c model.Config, cl api.OpenvpnClient) bool {
	m.mu.Lock()
	p, ok := m.proofs[model.Str(cl.Certificate)]
	m.mu.Unlock()
	if !ok {
		return false
	}
	who, ok := p.Caller(c)
	return ok && who.Name == model.Str(cl.User) && model.MayUse(c, who.Name, p.Groups(), api.AccessVpn)
}

// settings are what a client gets when it connects: its addresses, and for OpenVPN
// the networks behind it.
func settings(i api.Interface, cl api.OpenvpnClient) []string {
	var out []string
	for _, x := range model.List(cl.Addresses) {
		a, err := netip.ParseAddr(x)
		if err != nil {
			continue
		}
		for _, y := range model.List(i.Addresses) {
			n, err := netip.ParsePrefix(y)
			switch {
			case err != nil || !n.Contains(a):
			case a.Is4():
				out = append(out, fmt.Sprintf("ifconfig-push %s %s", a, mask(n.Bits())))
			default:
				out = append(out, fmt.Sprintf("ifconfig-ipv6-push %s/%d %s", a, n.Bits(), n.Addr()))
			}
		}
	}
	for _, x := range model.List(cl.Networks) {
		n, err := netip.ParsePrefix(x)
		switch {
		case err != nil:
		case n.Addr().Is4():
			out = append(out, fmt.Sprintf("iroute %s %s", n.Addr(), mask(n.Bits())))
		default:
			out = append(out, fmt.Sprintf("iroute-ipv6 %s", n))
		}
	}
	return out
}

func mask(bits int) netip.Addr {
	m := ^uint32(0) << (32 - bits)
	return netip.AddrFrom4([4]byte{byte(m >> 24), byte(m >> 16), byte(m >> 8), byte(m)})
}

// answer tells OpenVPN what was decided about a client.
func (m *Manager) answer(t *tunnel, event, id, key string, env map[string]string) {
	c, i, ok := m.find(t.name)
	con := t.asking(id)
	if !ok || con == nil {
		return
	}
	cl, err := m.decide(c, i, env)
	if err != nil {
		r := refusal{err.Error(), ""}
		errors.As(err, &r)
		if r.why != "" {
			who := cl.Name
			if who == "" {
				who = env["common_name"]
			}
			m.tell(who, fmt.Sprintf("%s could not connect to %s: %s", who, t.name, r.why))
		}
		_, err = con.ask(fmt.Sprintf("client-deny %s %s %s %s", id, key, quote("refused"), quote(r.tell)), false)
	} else if event == "REAUTH" {
		_, err = con.ask(fmt.Sprintf("client-auth-nt %s %s", id, key), false)
	} else {
		s := settings(i, cl)
		t.mu.Lock()
		t.given[id] = strings.Join(s, "\n")
		t.mu.Unlock()
		_, err = con.ask(strings.Join(slices.Concat([]string{fmt.Sprintf("client-auth %s %s", id, key)}, s, []string{"END"}), "\n"), false)
	}
	if err != nil {
		slog.Warn("OpenVPN did not take the decision about a client", "tunnel", t.name, "client", cl.Name, "error", err)
	}
}

// asking notes that an answer for a client is on its way.
func (t *tunnel) asking(id string) *control {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.con != nil && t.asked != nil {
		t.asked[id] = true
	}
	return t.con
}

// missed returns the clients that wait for an answer to a question from before con.
// OpenVPN asks only once and leaves them waiting for a minute.
func (t *tunnel) missed(peers []peer) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for _, p := range peers {
		if t.asked != nil && !p.connected && p.certificate != "" && p.certificate != "UNDEF" && !t.asked[p.id] {
			out = append(out, p.id)
		}
	}
	t.asked = nil
	return out
}

// check ends the connections of clients that may not connect any more, and of those
// whose addresses or networks changed.
func (m *Manager) check(c model.Config, i api.Interface, t *tunnel, con *control, peers []peer) {
	for _, p := range peers {
		if !p.connected {
			continue
		}
		cl, ok := clientOf(i, p.certificate)
		t.mu.Lock()
		given, known := t.given[p.id]
		t.mu.Unlock()
		if ok && model.MayConnect(c, cl.Disabled, cl.Expires, cl.User) &&
			(!model.OpenvpnPassword(model.Openvpn(i), cl) || m.signedIn(c, cl)) &&
			(!known || given == strings.Join(settings(i, cl), "\n")) {
			continue
		}
		if _, err := con.ask("client-kill "+p.id, false); err != nil {
			slog.Warn("ending an OpenVPN connection", "tunnel", t.name, "client", p.certificate, "error", err)
		}
	}
}

// readPeers reads the answer to "status 3" of a server.
func readPeers(lines []string) []peer {
	var head []string
	var out []peer
	for _, l := range lines {
		f := strings.Split(l, "\t")
		if len(f) > 2 && f[0] == "HEADER" && f[1] == "CLIENT_LIST" {
			head = f[2:]
			continue
		}
		if f[0] != "CLIENT_LIST" || len(f) < 2 {
			continue
		}
		get := func(name string) string {
			if n := slices.Index(head, name); n >= 0 && n+1 < len(f) {
				return f[n+1]
			}
			return ""
		}
		number := func(name string) int64 { n, _ := strconv.ParseInt(get(name), 10, 64); return n }
		p := peer{id: get("Client ID"), certificate: get("Common Name"), from: place(get("Real Address")), four: get("Virtual Address"), six: get("Virtual IPv6 Address"),
			rx: number("Bytes Received"), tx: number("Bytes Sent")}
		if n := number("Connected Since (time_t)"); n > 0 {
			p.since = time.Unix(n, 0)
		}
		p.connected = p.four != "" && p.certificate != "UNDEF"
		out = append(out, p)
	}
	return out
}

// place writes where somebody connects from in the usual way.
func place(s string) string {
	for _, p := range []string{"udp4:", "udp6:", "udp:", "tcp4-server:", "tcp6-server:", "tcp4:", "tcp6:", "tcp:"} {
		s = strings.TrimPrefix(s, p)
	}
	if a, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()).String()
	}
	if n := strings.LastIndex(s, ":"); n > 0 { // IPv6 without brackets
		if a, err := netip.ParseAddr(s[:n]); err == nil {
			if port, err := strconv.ParseUint(s[n+1:], 10, 16); err == nil {
				return netip.AddrPortFrom(a.Unmap(), uint16(port)).String()
			}
		}
	}
	return s
}
