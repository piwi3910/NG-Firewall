package decrypt

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

// scanner stands in for ClamAV.
func scanner(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var all []byte
				for b := make([]byte, 4096); !bytes.HasSuffix(all, make([]byte, 4)); {
					n, err := c.Read(b)
					if all = append(all, b[:n]...); err != nil {
						return
					}
				}
				say := "stream: OK\x00"
				if bytes.Contains(all, []byte("malware")) {
					say = "stream: Test.Bad FOUND\x00"
				}
				_, _ = io.WriteString(c, say)
			}()
		}
	}()
	return path
}

func TestScans(t *testing.T) {
	w := newWorld(t, Settings{Scan: &malware.Settings{Socket: scanner(t), MaxSize: 1 << 20}}, nil, nil)
	w.acceptsAs(Way{Tls: api.PolicyTlsOpen, Scan: api.AntivirusModeBlock})
	// The server repeats what it is asked.
	out, st, _, err := w.visit("site.test", w.devices, "GET /fine HTTP/1.1\r\nHost: site.test\r\n\r\n")
	if err != nil || !strings.HasPrefix(out, "echo GET /fine") || st.NegotiatedProtocol != "http/1.1" {
		t.Error(out, st, err)
	}
	out, _, r, _ := w.visit("site.test", w.devices, "GET /malware?key=1 HTTP/1.1\r\nHost: site.test\r\n\r\n")
	if !strings.HasPrefix(out, "HTTP/1.1 403") || r.Result != api.DecryptionResultDecrypted {
		t.Error(out, r)
	}
	select {
	case r = <-w.proxy.reports:
	case <-time.After(5 * time.Second):
		t.Fatal("no report")
	}
	if f := r.Found; f == nil || f.Name != "Test.Bad" || f.URL != "https://site.test/malware" || !f.Stopped || r.Result != "" {
		t.Error(r, f)
	}
	// What is not HTTP passes as it is.
	if out, _, _, err := w.visit("site.test", w.devices, "malware"); err != nil || out != "echo malware" {
		t.Error(out, err)
	}
}

// Files are also scanned in connections that are not encrypted. The website is
// in the request there, and the web filter has to find it.
func TestScansAndFiltersWebsites(t *testing.T) {
	w, _ := website(t, Settings{
		Scan:       &malware.Settings{Socket: scanner(t), MaxSize: 1 << 20},
		WebFilters: []websites.Filter{{Name: "kids", Block: []string{"casino.example"}}, {Name: "school", OnlyAllowed: true}},
		Policies: []Policy{{Name: "p", Action: api.PolicyActionAllow, Scan: api.AntivirusModeBlock, WebFilter: "kids"},
			{Label: 1, Name: "q", Action: api.PolicyActionAllow, Scan: api.AntivirusModeBlock, WebFilter: "school"}},
	}, false, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "website") }))
	t.Cleanup(srv.Close)
	w.proxy.original = func(*net.TCPConn) (netip.AddrPort, error) {
		return netip.MustParseAddrPort(srv.Listener.Addr().String()), nil
	}
	for _, x := range []struct {
		label         byte
		first, second string
		blocked       bool
	}{
		{1, "GET / HTTP/1.1\r\nHost: www.casino.example\r\n\r\n", "", true},
		{1, "GET / HTTP/1.1\r\nHo", "st: www.casino.example\r\n\r\n", true}, // in two pieces
		{1, "GET / HTTP/1.1\r\nHost: www.site.test\r\n\r\n", "", false},
		{2, "GET / HTTP/1.0\r\n\r\n", "", true}, // names none, and only some are allowed
	} {
		w.proxy.answers = func(netip.AddrPort, netip.AddrPort) (ctmark.Marks, error) {
			return ctmark.Marks{Labels: []byte{x.label}}, nil
		}
		c, err := net.Dial("tcp", w.address)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, x.first)
		if x.second != "" {
			time.Sleep(50 * time.Millisecond)
			_, _ = io.WriteString(c, x.second)
		}
		b := make([]byte, 4096)
		n, _ := c.Read(b)
		_ = c.Close()
		r := <-w.proxy.reports
		if x.blocked != (n == 0) || x.blocked != (r.Result == api.DecryptionResultStopped) || !x.blocked && r.Result != "" {
			t.Errorf("%q: got %q, %+v", x.first, b[:n], r)
		}
		if x.blocked && x.label == 1 && r.Host != "www.casino.example" {
			t.Errorf("the report names %q", r.Host)
		}
	}
}
