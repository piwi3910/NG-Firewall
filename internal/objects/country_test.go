package objects

import (
	"compress/gzip"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

type answers func(*http.Request) *http.Response

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

func TestCountries(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "objects.json"), func() {})
	asked, broken := 0, false
	m.client.Transport = answers(func(r *http.Request) *http.Response {
		asked++
		w := &strings.Builder{}
		z := gzip.NewWriter(w)
		if broken {
			fmt.Fprint(z, "<html>sorry</html>\n")
		} else {
			fmt.Fprint(z, "1.0.0.0,1.0.0.255,BE\n1.0.1.0,1.0.1.255,BE\n1.0.2.0,1.0.2.255,NL\n10.0.0.0,10.255.255.255,BE\n2001:db8::,2001:db8:0:ffff:ffff:ffff:ffff:ffff,BE\nfe00::,ffff::,BE\n")
			fmt.Fprint(z, strings.Repeat("9.0.0.0,9.0.0.255,US\n", 100_000))
		}
		z.Close()
		return &http.Response{StatusCode: 200, Body: readCloser{strings.NewReader(w.String())}}
	})
	c := model.Config{Addresses: []api.Address{
		{Name: "be", Type: "country", Countries: &[]api.Country{"BE"}}, {Name: "nl", Type: "country", Countries: &[]api.Country{"NL"}}, {Name: "aq", Type: "country", Countries: &[]api.Country{"AQ"}},
	}}
	broken = true
	m.Define(c)
	m.refreshDue(t.Context())
	if s := m.Status("be")[0]; s.Error == nil || s.Count != 0 {
		t.Errorf("took a web page: %+v", s)
	}
	broken, asked = false, 0
	m = func() *Manager { n := New(m.path, func() {}); n.client = m.client; return n }()
	m.Define(c)
	m.refreshDue(t.Context())
	for name, want := range map[string]string{"be": "1.0.0.0/23 2001:db8::/48", "nl": "1.0.2.0/24", "aq": ""} {
		if got := strings.Join(words(m.Resolve(c)[name]), " "); got != want {
			t.Errorf("%s has %q", name, got)
		}
	}
	c.Addresses[0].Countries = &[]api.Country{"NL"}
	m.Define(c)
	m.refreshDue(t.Context())
	if asked != 1 || m.Status("be")[0].Entries[0] != "1.0.2.0/24" {
		t.Errorf("downloaded %d times, %v", asked, m.Status("be"))
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(m.path), "countries-*")); len(left) > 0 {
		t.Error("left files behind", left)
	}
	_ = os.Remove(m.countriesFile())
}

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }
