package quarantine

import (
	"context"
	_ "embed"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	pages "github.com/azrtydxb/Kuvryn-Guard/internal/page"
)

// An isolated device gets a page that says so in place of every web page without
// TLS. Phones and computers look for such a page by themselves when they have
// no connection, but need an answer to their DNS query first. So every name gets
// an address, which nobody has. The rules send port 80 to the page anyway.

//go:embed notice.html
var noticeText string

var noticeTemplate = template.Must(pages.New("notice").Parse(noticeText))

// nowhere is from a network for documentation.
var nowhere = net.IPv4(192, 0, 2, 1).To4()

type page struct {
	srv  *http.Server
	dns  *dns.Server
	next time.Time // when a port that was busy is tried again
}

func (p *page) stop() {
	if p.srv != nil {
		_ = p.srv.Close()
		_ = p.dns.PacketConn.Close()
		p.srv, p.dns = nil, nil
	}
}

// keep opens or closes the ports.
func (p *page) keep(ctx context.Context, m *Manager) {
	m.mu.Lock()
	on := model.ShowsNotice(m.c)
	m.mu.Unlock()
	if !on {
		p.stop()
		return
	}
	if p.srv != nil || time.Now().Before(p.next) {
		return
	}
	addr := ":" + strconv.Itoa(model.NoticePort)
	l, err := net.Listen("tcp", addr)
	var u net.PacketConn
	if err == nil {
		if u, err = net.ListenPacket("udp", addr); err != nil {
			_ = l.Close()
		}
	}
	if err != nil {
		p.next = time.Now().Add(30 * time.Second)
		slog.Error("isolated devices do not get the page that says so", "error", err)
		return
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(m.notice), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	p.srv.SetKeepAlivesEnabled(false) // a connection must not go on after the release
	p.dns = &dns.Server{PacketConn: u, Handler: dns.HandlerFunc(answer), UDPSize: 1232}
	go func(s *http.Server) { _ = s.Serve(netutil.LimitListener(l, 100)) }(p.srv)
	go func(s *dns.Server) { _ = s.ActivateAndServe() }(p.dns)
}

func answer(w dns.ResponseWriter, q *dns.Msg) {
	r := new(dns.Msg).SetReply(q)
	if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeA {
		// Short, because the device asks again after its release.
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: nowhere}}
	}
	_ = w.WriteMsg(r)
}

func (m *Manager) notice(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	remote, _ := netip.ParseAddrPort(r.RemoteAddr)
	from := remote.Addr().Unmap().WithZone("")
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	for _, d := range m.Status().Devices {
		for _, a := range d.Addresses {
			if a == from.String() {
				h.Set("Content-Type", "text/html; charset=utf-8")
				_ = noticeTemplate.Execute(w, map[string]string{"Device": d.Id, "Text": model.Str(c.Quarantine.NoticeText),
					"Until": d.Until.In(model.Location(c)).Format("2 January 2006, 15:04")})
				return
			}
		}
	}
	http.Error(w, "This device is not isolated. Load the page again.", http.StatusServiceUnavailable)
}
