package decrypt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// world has an authority that the proxy trusts, a server and a proxy without
// firewall rules.
type world struct {
	t       *testing.T
	proxy   *Proxy
	address string // of the proxy
	public  *issuer
	seen    chan string // what passed in the clear, from the client
	devices *x509.CertPool
}

func parse(t *testing.T, b []byte) *issuer {
	t.Helper()
	c, k, err := ParseAuthority(b)
	if err != nil {
		t.Fatal(err)
	}
	i, err := newIssuer(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func pool(i *issuer) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(i.ca)
	return p
}

func newWorld(t *testing.T, s Settings, maker func(w *world) *issuer, change func(*tls.Config)) *world {
	t.Helper()
	b, err := NewAuthority("fw")
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(s, b)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := NewAuthority("public")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, proxy: p, public: parse(t, pub), seen: make(chan string, 100), devices: pool(p.issuer)}
	p.roots = pool(w.public)
	from := w.public
	if maker != nil {
		from = maker(w)
	}
	cert, err := from.certificate(&x509.Certificate{DNSNames: []string{"site.test", "www.apple.com"}, NotAfter: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"h2", "http/1.1"}}
	if change != nil {
		change(cfg)
	}
	srv, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() {
		for {
			c, err := srv.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s := tls.Server(c, cfg)
				b, _ := io.ReadAll(s) // until the client is done sending
				_, _ = io.WriteString(s, "echo "+string(b))
			}()
		}
	}()
	p.original = func(*net.TCPConn) (netip.AddrPort, error) { return srv.Addr().(*net.TCPAddr).AddrPort(), nil }
	p.through = func(context.Context, netip.AddrPort, netip.AddrPort, uint32) (*net.TCPConn, *net.TCPConn, error) {
		one, two := pipe(t)
		three, four := pipe(t)
		go func() {
			var b bytes.Buffer
			_, _ = io.Copy(io.MultiWriter(three, &b), two)
			_ = three.CloseWrite()
			w.seen <- b.String()
		}()
		go func() { _, _ = io.Copy(two, three); _ = two.CloseWrite() }()
		return one, four, nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = p.Accept(l, Way{Mark: 1, Tls: api.PolicyTlsOpen}) }()
	w.address = l.Addr().String()
	return w
}

func pipe(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	defer l.Close()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	b, err := l.Accept()
	if err != nil {
		t.Error(err)
		return nil, nil
	}
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// visit sends text and returns the answer, the maker of the certificate and
// what the proxy reported.
func (w *world) visit(name string, trust *x509.CertPool, text string) (string, *tls.ConnectionState, Report, error) {
	w.t.Helper()
	var out string
	var st *tls.ConnectionState
	c, err := tls.Dial("tcp", w.address, &tls.Config{ServerName: name, RootCAs: trust, NextProtos: []string{"h2", "http/1.1"}})
	if err == nil {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		s := c.ConnectionState()
		st = &s
		_, _ = io.WriteString(c, text)
		_ = c.CloseWrite()
		var b []byte
		b, err = io.ReadAll(c)
		out = string(b)
	}
	select {
	case r := <-w.proxy.reports:
		return out, st, r, err
	case <-time.After(5 * time.Second):
		w.t.Fatal("no report")
	}
	return "", nil, Report{}, nil
}

func TestDecrypts(t *testing.T) {
	w := newWorld(t, Settings{}, nil, nil)
	big := strings.Repeat("a secret. ", 100_000)
	out, st, r, err := w.visit("site.test", w.devices, big)
	if err != nil || out != "echo "+big {
		t.Fatalf("got %d bytes, %v", len(out), err)
	}
	if st.NegotiatedProtocol != "h2" || r.Result != api.DecryptionResultDecrypted || r.Host != "site.test" {
		t.Errorf("protocol %q, report %+v", st.NegotiatedProtocol, r)
	}
	if got := <-w.seen; got != big {
		t.Errorf("inspection saw %d bytes in the clear", len(got))
	}
}

func TestLeavesExceptionsAlone(t *testing.T) {
	for host, s := range map[string]Settings{"site.test": {ExceptHosts: []string{"Site.test"}}, "www.apple.com": {}} {
		w := newWorld(t, s, nil, nil)
		// The client sees the real certificate.
		out, _, r, err := w.visit(host, pool(w.public), "hi")
		if err != nil || out != "echo hi" || r.Result != api.DecryptionResultPassed || r.Reason == "" {
			t.Errorf("%s: %q %v %+v", host, out, err, r)
		}
		if got := <-w.seen; strings.Contains(got, "hi") && len(got) < 10 {
			t.Errorf("%s was decrypted", host)
		}
	}
	w := newWorld(t, Settings{DecryptAll: true}, nil, nil)
	if _, _, r, err := w.visit("www.apple.com", w.devices, "hi"); err != nil || r.Result != api.DecryptionResultDecrypted {
		t.Errorf("with everything: %v %+v", err, r)
	}
}

func TestLearnsRefusals(t *testing.T) {
	w := newWorld(t, Settings{}, nil, nil)
	pinned := pool(w.public)
	if _, _, r, err := w.visit("site.test", pinned, "hi"); err == nil || r.Result != api.DecryptionResultStopped || r.Reason != reasonRefused {
		t.Fatalf("first: %v %+v", err, r)
	}
	if out, _, r, err := w.visit("site.test", pinned, "hi"); err != nil || out != "echo hi" || r.Result != api.DecryptionResultPassed {
		t.Fatalf("second: %q %v %+v", out, err, r)
	}
	if l := w.proxy.Status().Learned; len(l) != 1 || l[0].Host != "site.test" || l[0].Source == nil {
		t.Errorf("learned %+v", l)
	}
	w.proxy.Forget()
	if _, _, r, _ := w.visit("site.test", w.devices, "hi"); r.Result != api.DecryptionResultDecrypted {
		t.Errorf("after forgetting: %+v", r)
	}

	w = newWorld(t, Settings{StopOnFailure: true}, nil, nil)
	for range 2 {
		if _, _, r, err := w.visit("site.test", pool(w.public), "hi"); err == nil || r.Result != api.DecryptionResultStopped {
			t.Errorf("strict: %v %+v", err, r)
		}
	}
	if l := w.proxy.Status().Learned; len(l) != 0 {
		t.Errorf("strict, but learned %+v", l)
	}
}

// OpenSSL, which many programs use, refuses in its own way.
func TestLearnsRefusalsOfOpenSSL(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("there is no openssl")
	}
	w := newWorld(t, Settings{}, nil, nil)
	_ = exec.Command(bin, "s_client", "-verify_return_error", "-servername", "site.test", "-connect", w.address).Run()
	if r := <-w.proxy.reports; r.Reason != reasonRefused {
		t.Errorf("%+v", r)
	}
	if l := w.proxy.Status().Learned; len(l) != 1 {
		t.Errorf("learned %+v", l)
	}
}

func TestServerAsksForCertificate(t *testing.T) {
	ask := func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert }
	w := newWorld(t, Settings{}, nil, ask)
	if _, _, r, _ := w.visit("site.test", pool(w.public), "hi"); r.Result != api.DecryptionResultPassed || r.Reason != reasonClient {
		t.Errorf("%+v", r)
	}
	w = newWorld(t, Settings{StopOnFailure: true}, nil, ask)
	if _, _, r, err := w.visit("site.test", pool(w.public), "hi"); err == nil || r.Result != api.DecryptionResultStopped {
		t.Errorf("strict: %v %+v", err, r)
	}
}

// A client must not trust a server through us that it would not trust itself.
func TestBadServerStaysBad(t *testing.T) {
	w := newWorld(t, Settings{}, func(*world) *issuer {
		b, _ := NewAuthority("nobody")
		return parse(t, b)
	}, nil)
	for range 2 {
		if _, _, r, err := w.visit("site.test", w.devices, "hi"); err == nil || r.Reason != reasonUntrusted {
			t.Errorf("untrusted server: %v %+v", err, r)
		}
	}
	w = newWorld(t, Settings{}, nil, nil)
	if _, _, _, err := w.visit("bank.test", w.devices, "hi"); err == nil || !strings.Contains(err.Error(), "not bank.test") {
		t.Errorf("wrong name: %v", err)
	}
}

func TestPassesOtherProtocols(t *testing.T) {
	w := newWorld(t, Settings{}, nil, nil)
	c, err := net.Dial("tcp", w.address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
	_ = c.(*net.TCPConn).CloseWrite()
	if got := <-w.seen; got != "GET / HTTP/1.1\r\n\r\n" {
		t.Errorf("passed %q", got)
	}
	if r := <-w.proxy.reports; r.Result != api.DecryptionResultPassed || r.Reason != reasonNotTLS {
		t.Errorf("%+v", r)
	}
}

// An infected device can ask a server of its own for any name. What it finds
// there must not keep others from being inspected.
func TestLearnsAboutOneServerOnly(t *testing.T) {
	w := newWorld(t, Settings{}, nil, func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert })
	_, _, r, _ := w.visit("site.test", pool(w.public), "hi")
	if r.Reason != reasonClient {
		t.Fatalf("%+v", r)
	}
	if why := w.proxy.refused("10.0.0.9", r.Dest, "site.test"); why != reasonClient {
		t.Errorf("forgot the server: %q", why)
	}
	if why := w.proxy.refused("10.0.0.9", "192.0.2.1", "site.test"); why != "" {
		t.Errorf("another server with this name is left alone: %s", why)
	}
}

func TestExtendedValidation(t *testing.T) {
	if !isExtendedValidation(&x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 2}, {2, 23, 140, 1, 1}}, DNSNames: []string{"bank.test"}}, "bank.test") {
		t.Error("not recognised")
	}
	if isExtendedValidation(&x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 1}}, DNSNames: []string{"bank.test"}}, "bank.test") {
		t.Error("an ordinary certificate passes as extended")
	}
	if isExtendedValidation(&x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{{2, 23, 140, 1, 1}}, DNSNames: []string{"evil.test"}}, "bank.test") {
		t.Error("the certificate of another name counts")
	}
}

func FuzzHello(f *testing.F) {
	a, b := net.Pipe()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "site.test", NextProtos: []string{"h2"}}).Handshake()
	}()
	h, raw, err := readHello(b)
	_ = b.Close()
	if err != nil || h.name != "site.test" || len(h.protocols) != 1 {
		f.Fatalf("%+v %v", h, err)
	}
	for i := range raw {
		if _, err := parseHello(raw[:i]); err != errShort {
			f.Fatalf("%d of %d bytes: %v", i, len(raw), err)
		}
	}
	// The same message in small records.
	var small []byte
	for m := raw[5:]; len(m) > 0; {
		n := min(100, len(m))
		small = append(append(small, 22, 3, 1, 0, byte(n)), m[:n]...)
		m = m[n:]
	}
	if h, err := parseHello(small); err != nil || h.name != "site.test" {
		f.Fatalf("in small records: %+v %v", h, err)
	}
	f.Add(raw)
	f.Add(small)
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = parseHello(b) })
}
