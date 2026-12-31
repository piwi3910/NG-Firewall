package dnsfilter

import (
	"context"
	"encoding/base32"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
)

func randomLabel(r *rand.Rand, letters string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[r.IntN(len(letters))]
	}
	return string(b)
}

// ask makes n questions, one every step.
func ask(n int, step time.Duration, q func(i int) asked) []asked {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	out := make([]asked, n)
	for i := range out {
		out[i] = q(i)
		out[i].Time = at.Add(time.Duration(i) * step)
		if out[i].Client == "" {
			out[i].Client = "192.168.1.10"
		}
	}
	return out
}

func TestLook(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	const letters = "abcdefghijklmnopqrstuvwxyz"
	data := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	}
	words := strings.Fields("shop mail news cloud garden bakery hotel music photo travel school bank sport library kitchen flower market street winter summer river mountain forest harbour castle bridge")
	for name, c := range map[string]struct {
		questions []asked
		ignore    []string
		want      string
	}{
		"data in long names":        {ask(200, time.Second, func(int) asked { return asked{Name: data(30) + ".t.evil.example.com.", Type: "A"} }), nil, "tunnel example.com"},
		"short names, unusual kind": {ask(200, time.Second, func(int) asked { return asked{Name: data(4) + ".evil.net.", Type: "NULL"} }), nil, "tunnel evil.net"},
		"below a shared domain":     {ask(200, time.Second, func(int) asked { return asked{Name: data(30) + ".evil.duckdns.org.", Type: "TXT"} }), nil, "tunnel evil.duckdns.org"},
		"ignored":                   {ask(200, time.Second, func(int) asked { return asked{Name: data(30) + ".evil.net.", Type: "TXT"} }), []string{"evil.net"}, ""},
		"already blocked":           {ask(200, time.Second, func(int) asked { return asked{Name: data(30) + ".evil.net.", Type: "TXT", Filter: "blocked"} }), nil, ""},
		"the same names again": {ask(2000, 100*time.Millisecond, func(i int) asked {
			return asked{Name: fmt.Sprintf("a-very-long-name-of-a-server-somewhere-%d.example.com.", i%30), Type: "TXT"}
		}), nil, ""},
		"virus scanner": {ask(2000, 100*time.Millisecond, func(int) asked { return asked{Name: data(30) + ".sophosxl.net.", Type: "TXT"} }), nil, ""},
		"video servers": {ask(500, time.Second, func(int) asked { return asked{Name: "r4---sn-" + data(6) + ".cdn.example.com.", Type: "A"} }), nil, ""},
		"reverse names": {ask(500, time.Second, func(i int) asked {
			return asked{Name: fmt.Sprintf("%d.%d.168.192.in-addr.arpa.", i%250, i/250), Type: "PTR", Code: "NXDOMAIN"}
		}), nil, ""},
		"slow": {ask(200, time.Minute, func(int) asked { return asked{Name: data(30) + ".evil.net.", Type: "TXT"} }), nil, ""},
		"random domains": {ask(100, 5*time.Second, func(int) asked {
			return asked{Name: randomLabel(r, letters, 12) + ".com.", Type: "A", Code: "NXDOMAIN"}
		}), nil, "random-names "},
		"random domains that exist": {ask(100, 5*time.Second, func(int) asked { return asked{Name: randomLabel(r, letters, 12) + ".com.", Type: "A", Code: "NOERROR"} }), nil, ""},
		"many old links": {ask(300, time.Second, func(int) asked {
			return asked{Name: words[r.IntN(len(words))] + words[r.IntN(len(words))] + ".com.", Type: "A", Code: "NXDOMAIN"}
		}), nil, ""},
		"a browser tries its network": {ask(100, time.Second, func(int) asked { return asked{Name: randomLabel(r, letters, 12) + ".", Type: "A", Code: "NXDOMAIN"} }), nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			// As they are read: each look has the end of the one before.
			d, got := newDetector(), map[string]bool{}
			const part = 20
			for i := 0; i < len(c.questions); i += part {
				for _, f := range d.look(c.questions[max(0, i-5):min(i+part, len(c.questions))], c.ignore) {
					got[string(f.Kind)+" "+model.Str(f.Domain)] = true
					if f.Device != "192.168.1.10" || len(f.Samples) != maxSamples {
						t.Errorf("found %+v", f)
					}
				}
			}
			if c.want == "" && len(got) > 0 || c.want != "" && (len(got) != 1 || !got[c.want]) {
				t.Errorf("found %v, want %q", got, c.want)
			}
		})
	}
}

func TestLooksRandom(t *testing.T) {
	for _, n := range strings.Fields("wikipedia rechtsschutz angstschweiss sparkasse hypothekenrechner krankenhaus strengthsfinder schwarzwald przedszkole windows11 4chan web2print mp3juices b2bmarketing newyorktimes") {
		if looksRandom(n) {
			t.Errorf("%s looks random", n)
		}
	}
	r, hits := rand.New(rand.NewPCG(3, 4)), 0
	for range 1000 {
		if looksRandom(randomLabel(r, "abcdefghijklmnopqrstuvwxyz", 14)) {
			hits++
		}
	}
	if hits < 400 {
		t.Errorf("only %d of 1000 random names look random", hits)
	}
}

func TestStopped(t *testing.T) {
	dir := t.TempDir()
	m := New(dir)
	told, isolated, reread := 0, 0, 0
	m.Report = func(_ netip.Addr, _ string, act bool) {
		told++
		if act {
			isolated++
		}
	}
	m.Reread = func(context.Context) error { reread++; return nil }
	block := api.DnsSuspiciousActionBlock
	m.config = &api.DnsFilter{Suspicious: &api.DnsSuspicious{}}
	found := api.DnsFind{Kind: api.DnsFindKindTunnel, Device: "192.168.1.10", Domain: model.Ptr("evil.net"), First: time.Now(), Last: time.Now(), Names: 80, Samples: []string{"a.evil.net"}}
	m.suspect([]api.DnsFind{found})
	m.restop(t.Context())
	file := filepath.Join(dir, render.DnsStoppedName)
	if _, err := os.Stat(file); err == nil || reread != 0 || told != 1 || isolated != 0 {
		t.Fatalf("alert alone did more: reread %d, told %d, isolated %d", reread, told, isolated)
	}
	m.config.Suspicious = &api.DnsSuspicious{Action: &block, Quarantine: model.Ptr(true)}
	m.suspect([]api.DnsFind{found})
	m.restop(t.Context())
	m.restop(t.Context())
	if b, _ := os.ReadFile(file); string(b) != "server=/evil.net/\n" || reread != 1 || isolated != 1 || len(m.Finds()) != 1 {
		t.Fatalf("stopped %q, reread %d, isolated %d, finds %v", b, reread, isolated, m.Finds())
	}
	if again := New(dir).Finds(); len(again) != 1 || again[0].StoppedUntil == nil {
		t.Errorf("after a restart: %+v", again)
	}
	if m.Forget(t.Context(), "192.168.1.10", "other.net") || !m.Forget(t.Context(), "192.168.1.10", "evil.net") {
		t.Error("the wrong one was forgotten")
	}
	if b, _ := os.ReadFile(file); len(b) != 0 || reread != 2 {
		t.Errorf("still stopped: %q", b)
	}
	// The time is over.
	m.suspect([]api.DnsFind{found})
	m.restop(t.Context())
	m.finds[0].StoppedUntil = model.Ptr(time.Now().Add(-time.Second))
	m.restop(t.Context())
	if b, _ := os.ReadFile(file); len(b) != 0 || len(m.Finds()) != 1 {
		t.Errorf("stopped for ever: %q", b)
	}
}
