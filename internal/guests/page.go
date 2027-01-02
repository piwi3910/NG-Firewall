package guests

import (
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/netutil"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	pages "github.com/azrtydxb/Kuvryn-Guard/internal/page"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/strong"
)

//go:embed page.html
var pageText string

var pageTemplate = template.Must(pages.New("page").Parse(pageText))

const (
	maxForm        = 8 << 10
	maxConnections = 1000
)

// page serves the page on one of the two ports, without (0) or with TLS (1).
type page struct {
	m    *Manager
	at   int
	srv  *http.Server
	next time.Time // when a port that was busy is tried again
}

func (p *page) stop() {
	if p.srv != nil {
		_ = p.srv.Close()
		p.srv = nil
	}
}

func (p *page) fault(s string) {
	p.m.mu.Lock()
	defer p.m.mu.Unlock()
	p.m.faults[p.at] = s
}

// keep opens or closes the port.
func (p *page) keep(ctx context.Context, on bool) {
	if !on {
		p.stop()
		p.fault("")
		return
	}
	if p.srv != nil || time.Now().Before(p.next) {
		return
	}
	port := []int{model.GuestPort, model.GuestSecurePort}[p.at]
	l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		p.next = time.Now().Add(30 * time.Second)
		p.fault(fmt.Sprintf("The page cannot use port %d: %v", port, err))
		slog.Error("guests cannot sign in", "error", err)
		return
	}
	p.fault("")
	l = netutil.LimitListener(l, maxConnections)
	if p.at == 1 {
		l = tls.NewListener(l, strong.Server(&tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := p.m.certificate(); c != nil {
				return c, nil
			}
			return nil, errors.New("there is no certificate yet")
		}}))
	}
	p.srv = &http.Server{
		Handler: http.HandlerFunc(p.serve), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 40 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	go func(s *http.Server) { _ = s.Serve(l) }(p.srv)
}

func (m *Manager) certificate() *tls.Certificate {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	return m.issued(c)
}

func (m *Manager) issued(c model.Config) *tls.Certificate {
	g, _ := model.Guests(c)
	if x := m.Certificate(model.Str(g.Certificate)); x != nil && (x.Leaf == nil || time.Now().Before(x.Leaf.NotAfter)) {
		return x
	}
	return nil
}

func (m *Manager) ready(c model.Config) bool { return model.GuestName(c) != "" && m.issued(c) != nil }

// view is what the page shows.
type view struct {
	Title, Welcome           string
	Terms                    []string
	In                       bool
	Until                    time.Time
	Left                     string
	User                     string
	Destination              string
	Accept, Voucher, Account bool
	NoAccount                bool // accounts are on, but the page has no encryption
	Error                    string
	Name, Code               string
	NeedCode                 bool
}

// serve answers a device of a guest. Devices look for a page such as this one
// with a request for some web page of their maker, and get sent here.
func (p *page) serve(w http.ResponseWriter, r *http.Request) {
	m := p.m
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	addr := remote.Addr().Unmap().WithZone("")
	iface, mac := "", ""
	if err == nil {
		iface, mac = m.device(r.Context(), c, addr)
	}
	if mac == "" {
		h.Set("Connection", "close")
		http.Error(w, "This page is for devices that are connected directly to the guest network.", http.StatusForbidden)
		return
	}
	i, _ := model.FindInterface(c, iface)
	at := model.FirstIPv4(i)
	if l, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && addr.Is6() {
		// This device may have no IPv4. It got here at an address it can reach.
		at = l.AddrPort().Addr().WithZone("")
	}
	own := netip.AddrPortFrom(at, model.GuestPort).String()
	url := "http://" + own
	ready := m.ready(c)
	if ready {
		own = strings.TrimPrefix(render.GuestURL(c), "https://")
		url = render.GuestURL(c)
	}
	if !strings.EqualFold(r.Host, own) || ready && p.at == 0 {
		// The connection must not be used for the real server afterwards.
		h.Set("Connection", "close")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Sign in to the network first: "+url, http.StatusNetworkAuthenticationRequired)
			return
		}
		http.Redirect(w, r, url+"/", http.StatusFound)
		return
	}
	m.mu.Lock()
	until, in := m.active(c, time.Now())[mac]
	user := m.state.Devices[mac].User
	m.mu.Unlock()
	g, _ := model.Guests(c)
	has := func(x api.GuestAccessMethods) bool { return slices.Contains(model.List(g.Methods), x) }
	v := view{
		Title: *g.Title, Welcome: model.Str(g.Welcome), Terms: model.List(g.Terms), Destination: model.Str(g.Destination),
		In: in, Until: until, User: user, Left: left(time.Until(until)),
		Accept: has(api.GuestAccessMethodsTerms), Voucher: has(api.GuestAccessMethodsVoucher),
		Account: has(api.GuestAccessMethodsUser) && p.at == 1, NoAccount: has(api.GuestAccessMethodsUser) && p.at == 0,
	}
	status := http.StatusOK
	switch r.Method + " " + r.URL.Path {
	case "GET /", "HEAD /":
	case "GET /api":
		// RFC 8908
		h.Set("Content-Type", "application/captive+json")
		out := map[string]any{"captive": !in, "user-portal-url": url + "/"}
		if in {
			out["seconds-remaining"] = int(time.Until(until).Seconds())
		}
		_ = json.NewEncoder(w).Encode(out)
		return
	case "POST /leave":
		if err := m.End(r.Context(), mac); err != nil && !errors.Is(err, ErrNotFound) {
			slog.Error("a guest cannot sign out", "error", err)
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	case "POST /":
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		a := attempt{method: api.GuestAccessMethods(r.PostFormValue("method")), voucher: r.PostFormValue("voucher"), user: strings.TrimSpace(r.PostFormValue("user")), password: r.PostFormValue("password"), code: strings.TrimSpace(r.PostFormValue("code"))}
		if a.method == api.GuestAccessMethodsUser && !v.Account {
			err = errors.New("signing in with a password is not possible right now")
		} else {
			err = m.enter(r.Context(), addr, mac, a)
		}
		if err == nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		status = http.StatusUnprocessableEntity
		v.Name, v.Code, v.NeedCode = a.user, a.voucher, errors.Is(err, auth.ErrCodeNeeded)
		if s := err.Error(); !v.NeedCode {
			v.Error = strings.ToUpper(s[:1]) + s[1:] + "."
		}
	default:
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		if err := pageTemplate.Execute(w, v); err != nil {
			slog.Debug("the page for guests was not sent", "error", err)
		}
	}
}

// device finds the guest interface and hardware address behind an address.
func (m *Manager) device(ctx context.Context, c model.Config, addr netip.Addr) (iface, mac string) {
	ns, err := m.Neighbours(ctx)
	if err != nil {
		slog.Error("guests cannot sign in", "error", err)
		return "", ""
	}
	ports := model.GuestInterfaces(c)
	for _, n := range ns {
		if n.Addr == addr && slices.Contains(ports, n.Interface) {
			return n.Interface, n.MAC
		}
	}
	return "", ""
}

// left writes a time as a person would.
func left(d time.Duration) string {
	n, unit := int(d.Minutes())+1, "minute"
	if n >= 48*60 {
		n, unit = n/60/24, "day"
	} else if n >= 120 {
		n, unit = n/60, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}
