package decrypt

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/malware"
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
