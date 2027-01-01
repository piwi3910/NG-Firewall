package decrypt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/certs"
	"github.com/piwi3910/NG-Firewall/internal/ctmark"
)

// in makes the proxy of w treat its clients in another way.
func (w *world) in(mode api.PolicyTls) { w.acceptsAs(Way{Tls: mode}) }

func (w *world) acceptsAs(way Way) {
	w.t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = l.Close() })
	none := func(_, _ netip.AddrPort) (ctmark.Marks, error) { return ctmark.Marks{Mark: 1}, nil }
	w.proxy.marks, w.proxy.answers = none, none
	go func() { _ = w.proxy.Accept(l, way) }()
	w.address = l.Addr().String()
}

func TestChecksCertificates(t *testing.T) {
	w := newWorld(t, Settings{ExceptHosts: []string{"left.test"}, ModeMask: 1}, nil, nil)
	w.in(api.PolicyTlsCheck)
	for range 2 { // the second time it knows the answer
		out, st, r, err := w.visit("site.test", pool(w.public), "hi")
		if err != nil || out != "echo hi" || r.Result != api.DecryptionResultChecked {
			t.Fatalf("got %q, %+v, %v", out, r, err)
		}
		if st.PeerCertificates[1].Subject.CommonName != w.public.ca.Subject.CommonName {
			t.Error("the client did not get the certificate of the server")
		}
	}
	for name, want := range map[string]string{"other.test": reasonName, "left.test": ""} {
		if _, _, r, _ := w.visit(name, pool(w.public), "hi"); want != "" && (r.Result != api.DecryptionResultStopped || r.Reason != want) || want == "" && r.Result != api.DecryptionResultPassed {
			t.Errorf("%s: got %+v", name, r)
		}
	}
}

func TestStopsBadCertificates(t *testing.T) {
	unknown := func(w *world) *issuer { return parse(w.t, must(NewAuthority("unknown"))) }
	for name, x := range map[string]struct {
		maker  func(*world) *issuer
		change func(*tls.Config)
		want   string
		result api.DecryptionResult
	}{
		"unknown authority":                 {unknown, nil, reasonUntrusted, api.DecryptionResultStopped},
		"wants a certificate of the client": {nil, func(c *tls.Config) { c.ClientAuth = tls.RequireAnyClientCert }, "", api.DecryptionResultChecked},
	} {
		w := newWorld(t, Settings{ModeMask: 1}, x.maker, x.change)
		w.in(api.PolicyTlsCheck)
		if _, _, r, _ := w.visit("site.test", pool(w.public), "hi"); r.Result != x.result || r.Reason != x.want {
			t.Errorf("%s: got %+v", name, r)
		}
	}
	w := newWorld(t, Settings{}, nil, nil)
	now := time.Now()
	from := func(c *x509.Certificate) []*x509.Certificate {
		c.DNSNames, c.Raw = []string{"site.test"}, []byte("another")
		made, err := w.public.certificate(c)
		if err != nil {
			t.Fatal(err)
		}
		return []*x509.Certificate{made.Leaf}
	}
	if bad, _ := w.proxy.judge(from(&x509.Certificate{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-24 * time.Hour)}), "site.test"); bad != reasonExpired {
		t.Errorf("expired: got %q", bad)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestOpensOwnServers(t *testing.T) {
	w := newWorld(t, Settings{ModeMask: 1, Inside: 28013}, nil, nil)
	server := must(w.proxy.original(nil))
	w.in(api.PolicyTlsOwnServers)
	w.proxy.dialAs = func(ctx context.Context, _ netip.Addr, _ netip.AddrPort, _ uint32) (*net.TCPConn, error) {
		c, err := new(net.Dialer).DialContext(ctx, "tcp", server.String())
		if err != nil {
			return nil, err
		}
		return c.(*net.TCPConn), nil
	}
	w.proxy.Own(nil)
	if out, _, r, err := w.visit("site.test", pool(w.public), "hi"); err != nil || out != "echo hi" || r.Result != api.DecryptionResultPassed || r.Reason != reasonNoCert || r.Inside != 28013 {
		t.Errorf("without the certificate: %q, %+v, %v", out, r, err)
	}
	<-w.seen
	b := must(certs.SelfSigned("ours", []string{"site.test"}))
	w.proxy.Own([][]byte{b})
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(b)
	if out, _, r, err := w.visit("site.test", trust, "hi"); err != nil || out != "echo hi" || r.Result != api.DecryptionResultDecrypted {
		t.Errorf("got %q, %+v, %v", out, r, err)
	}
	if got := <-w.seen; got != "hi" {
		t.Errorf("inspection saw %q", got)
	}
	// A visitor who does not like the certificate changes nothing for others.
	for range 4 {
		_, _, _, _ = w.visit("site.test", pool(w.proxy.issuer.Load()), "hi")
	}
	if _, _, r, _ := w.visit("site.test", trust, "hi"); r.Result != api.DecryptionResultDecrypted {
		t.Errorf("got %+v", r)
	}
}

func TestShowsTrust(t *testing.T) {
	m := NewManager(t.TempDir(), "")
	if err := m.Make("fw"); err != nil {
		t.Fatal(err)
	}
	first, der, _ := m.Authority()
	if err := m.Make("another"); err != nil {
		t.Fatal(err)
	}
	if again, _, _ := m.Authority(); again != first {
		t.Error("made a second one")
	}
	ca := must(x509.ParseCertificate(der))
	trust := x509.NewCertPool()
	trust.AddCert(ca)
	l := must(net.Listen("tcp", "127.0.0.1:0"))
	s := &http.Server{ReadHeaderTimeout: time.Second, TLSConfig: &tls.Config{GetCertificate: m.trustCertificate}, Handler: http.NotFoundHandler()}
	defer s.Close()
	go func() { _ = s.ServeTLS(l, "", "") }()
	for _, name := range []string{"127.0.0.1", "fw.home"} {
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{ServerName: name, RootCAs: trust})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		_ = c.Close()
	}
}
