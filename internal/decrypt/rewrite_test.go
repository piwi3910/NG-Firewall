package decrypt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway/front"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

// website is a proxy with one policy, in front of a server that answers with
// what it was asked.
func website(t *testing.T, s Settings, h2 bool, answer http.HandlerFunc) (*world, *http.Client) {
	t.Helper()
	s.Apps = []apps.App{}
	w := newWorld(t, s, nil, nil)
	cert, err := w.public.certificate(&x509.Certificate{DNSNames: []string{"api.anthropic.com", "claude.ai", "www.google.com", "chatgpt.com", "site.test"}, NotAfter: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(answer)
	srv.EnableHTTP2 = h2
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	at := netip.MustParseAddrPort(srv.Listener.Addr().String())
	w.proxy.original = func(*net.TCPConn) (netip.AddrPort, error) { return at, nil }
	w.proxy.answers = func(netip.AddrPort, netip.AddrPort) (ctmark.Marks, error) {
		return ctmark.Marks{Labels: []byte{1}}, nil
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = w.proxy.Accept(l, Way{Mark: 1, Tls: api.PolicyTlsOpen}) }()
	w.address = l.Addr().String()
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{RootCAs: w.devices},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", w.address)
		},
	}}
	t.Cleanup(c.CloseIdleConnections)
	return w, c
}

func ask(t *testing.T, c *http.Client, method, address, body string, headers ...string) (int, string) {
	t.Helper()
	q, _ := http.NewRequest(method, address, strings.NewReader(body))
	for i := 0; i < len(headers); i += 2 {
		q.Header.Add(headers[i], headers[i+1])
	}
	a, err := c.Do(q)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = a.Body.Close() }()
	b, err := io.ReadAll(a.Body)
	if err != nil {
		return 0, err.Error()
	}
	return a.StatusCode, string(b)
}

// restricted is a tenant restriction named "t".
func restricted(services ...api.TenantService) []Restriction {
	r := Restriction{Name: "t"}
	for _, s := range services {
		r.Services = append(r.Services, model.TenantHeaders(s)...)
	}
	return []Restriction{r}
}

func TestTenantRestriction(t *testing.T) {
	const org = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	tenants := restricted(api.TenantService{Service: "google", Tenants: &[]string{"example.com", "example.org"}}, api.TenantService{Service: "claude", Tenants: &[]string{org}})
	for _, h2 := range []bool{true, false} {
		var conns atomic.Int32
		w, c := website(t, Settings{Tenants: tenants, Policies: []Policy{{Name: "p", Action: api.PolicyActionAllow, Tenants: "t", Mark: 1}}}, h2, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			_, _ = io.WriteString(w, r.Proto+" "+r.Host+" "+r.RequestURI+" google="+strings.Join(r.Header.Values("X-GoogApps-Allowed-Domains"), "|")+
				" claude="+strings.Join(r.Header.Values("anthropic-allowed-org-ids"), "|")+r.Header.Get("anthropic-allowed-org-ids1")+" "+r.Header.Get("X-Forwarded-For")+" "+string(b))
			conns.Add(1)
		})
		proto := map[bool]string{true: "HTTP/2.0", false: "HTTP/1.1"}[h2]
		big := strings.Repeat("x", 200_000)
		if code, got := ask(t, c, "POST", "https://www.google.com/a%2Fb?q=1;2", big, "X-GoogApps-Allowed-Domains", "evil.com"); code != 200 || got != proto+" www.google.com /a%2Fb?q=1;2 google=example.com,example.org claude=  "+big {
			t.Errorf("google: %d %.300s", code, got)
		}
		// The engine reads what came from the client.
		c.CloseIdleConnections()
		if got := <-w.seen; len(got) < len(big) {
			t.Errorf("inspection saw %d bytes", len(got))
		}
		if code, got := ask(t, c, "GET", "https://claude.ai/", "", "Anthropic-Allowed-Org-Ids", "a", "Anthropic-Allowed-Org-Ids1", "b"); code != 200 || !strings.Contains(got, "claude="+org+" ") {
			t.Errorf("claude: %d %s", code, got)
		}
		if r := <-w.proxy.reports; r.Result != api.DecryptionResultDecrypted || r.Decision == nil || r.Decision.Policy != "p" {
			t.Errorf("%+v", r)
		}
		<-w.proxy.reports
		// All others stay closed.
		c.CloseIdleConnections()
		if code, _ := ask(t, c, "GET", "https://site.test/", ""); code != 0 {
			t.Error("a site was opened that no setting is about")
		}
		if r := <-w.proxy.reports; r.Result != "" {
			t.Errorf("%+v", r)
		}
	}
}

func TestWebSocketsStillWork(t *testing.T) {
	tenants := restricted(api.TenantService{Service: "chatgpt", Tenants: &[]string{"id"}})
	w, _ := website(t, Settings{Tenants: tenants, Policies: []Policy{{Name: "p", Action: api.PolicyActionAllow, Tenants: "t"}}}, false, func(w http.ResponseWriter, r *http.Request) {
		c, b, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"+r.Header.Get("ChatGPT-Allowed-Workspace-Id"))
		x := make([]byte, 4)
		_, _ = io.ReadFull(b, x)
		_, _ = c.Write(x)
	})
	c, err := tls.Dial("tcp", w.address, &tls.Config{ServerName: "chatgpt.com", RootCAs: w.devices, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	head := make([]byte, 0)
	for !strings.HasSuffix(string(head), "\r\n\r\nid") {
		b := make([]byte, 1)
		if _, err := c.Read(b); err != nil {
			t.Fatalf("%q %v", head, err)
		}
		head = append(head, b...)
	}
	_, _ = io.WriteString(c, "ping")
	if b, err := io.ReadAll(c); err != nil || string(b) != "ping" {
		t.Errorf("%q %v", b, err)
	}
}

func TestToAiGateway(t *testing.T) {
	var asked http.Header
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Clone()
		_, _ = io.WriteString(w, "gateway "+r.RequestURI)
	}))
	defer llm.Close()
	at, _ := url.Parse(llm.URL)
	f := front.New(at)
	dir := t.TempDir()
	socket := filepath.Join(dir, "taken.sock")
	ready := make(chan struct{})
	go func() {
		_ = f.Run(t.Context(), "127.0.0.1:0", filepath.Join(dir, "c.sock"), socket, func() { close(ready) })
	}()
	<-ready
	state := front.State{Secret: "s", Settled: true, Profiles: []front.Profile{{Name: "all", Any: true, Models: []string{"m"}}}}
	straight := func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "service "+r.RequestURI) }
	for name, stop := range map[string]bool{"allow": false, "deny": true} {
		_ = f.Set(front.State{Secret: "s"}) // it does not know the profiles yet
		w, c := website(t, Settings{AiGateway: socket, StopAi: stop, Policies: []Policy{{Name: "p", Action: api.PolicyActionAllow, Ai: api.PolicyAiGatewayOnly}}}, true, straight)
		code, got := ask(t, c, "POST", "https://api.anthropic.com/v1/messages?beta=true", "{}", "X-Api-Key", "mine")
		if stop && code != 503 || !stop && got != "service /v1/messages?beta=true" {
			t.Errorf("%s: %d %s", name, code, got)
		}
		_ = f.Set(state)
		w.proxy.settings.Load().gateway.next = time.Time{}
		if code, got := ask(t, c, "POST", "https://api.anthropic.com/v1/messages?beta=true", "{}", "X-Api-Key", "mine", "X-Ngfw-Source", "192.0.2.9"); code != 200 || got != "gateway /v1/messages?beta=true" {
			t.Errorf("%s: %d %s", name, code, got)
		}
		if asked.Get("X-Api-Key") != "mine" || asked.Get(front.SourceHeader) != "" || asked.Get(front.CallerHeader) == "" {
			t.Errorf("%v", asked)
		}
		<-w.proxy.reports
		// Another AI service is refused, and what is not one passes.
		if code, _ := ask(t, c, "GET", "https://claude.ai/", ""); code != 0 {
			t.Error("an AI website passes")
		}
		if r := <-w.proxy.reports; r.Reason != reasonAiOnly || r.Result != api.DecryptionResultStopped {
			t.Errorf("%+v", r)
		}
		_, _ = ask(t, c, "GET", "https://www.google.com/", "")
		if r := <-w.proxy.reports; r.Result != "" {
			t.Errorf("%+v", r)
		}
	}
}

func TestLabels(t *testing.T) {
	tenants := restricted(api.TenantService{Service: "slack", Tenants: &[]string{"T1", "T2"}}, api.TenantService{Service: "microsoft", Tenants: &[]string{"example.com"}})
	r := rewriter{host: "app.slack.com", tenants: tenants[0].Services}
	for range 20 { // the order of the headers differs
		h := http.Header{"X-Slack-Allowed-Workspaces": {"T9"}, "X-Slack-Allowed-Workspaces-Requester": {"T9"}}
		r.label(h, "app.slack.com")
		if len(h) != 2 || h.Get("X-Slack-Allowed-Workspaces") != "T1,T2" || h.Get("X-Slack-Allowed-Workspaces-Requester") != "T1" {
			t.Fatal(h)
		}
	}
	// Microsoft wants names below these to stay closed.
	c := &chooser{Settings: Settings{Tenants: tenants}}
	p := &Policy{Tenants: "t"}
	if c.rewrites(p, "login.microsoftonline.com", ctmark.Marks{}) == nil || c.rewrites(p, "device.login.microsoftonline.com", ctmark.Marks{}) != nil {
		t.Error("wrong hosts of Microsoft")
	}
}

func TestTenantBypass(t *testing.T) {
	tenants := restricted(api.TenantService{Service: "google", Tenants: &[]string{"example.com"}}, api.TenantService{Service: "slack", Tenants: &[]string{"T1"}},
		api.TenantService{Service: "dropbox", Tenants: &[]string{"d"}}, api.TenantService{Service: "github", Disabled: model.Ptr(true), Tenants: &[]string{"e"}})
	tenants[0].Services[0].Bypass = 3
	c := &chooser{Settings: Settings{Tenants: tenants, Proxied: 4, ProxyTenants: "t"}}
	out, proxied := ctmark.Marks{Labels: []byte{1 << 2}}, ctmark.Marks{Labels: []byte{1 << 3}}
	own, none := &Policy{Tenants: "t"}, &Policy{}
	for _, x := range []struct {
		p    *Policy
		host string
		m    ctmark.Marks
		want bool
	}{
		{own, "www.google.com", ctmark.Marks{}, true},
		{own, "www.google.com", out, false}, // left out from this service
		{own, "app.slack.com", out, true},   // but not from others
		{own, "github.com", ctmark.Marks{}, false},
		{none, "app.slack.com", ctmark.Marks{}, false},
		{none, "app.slack.com", proxied, true},
	} {
		if got := c.rewrites(x.p, x.host, x.m) != nil; got != x.want {
			t.Errorf("%+v: %v", x, got)
		}
	}
	// A bypass for one service does not leak into requests for another on the same connection.
	h := http.Header{}
	c.rewrites(own, "app.slack.com", out).label(h, "www.google.com")
	if h.Get("X-Googapps-Allowed-Domains") != "" {
		t.Error(h)
	}
	if r := c.rewrites(own, "www.dropbox.com", ctmark.Marks{}); !r.insists("www.dropbox.com") || (*rewriter)(nil).insists("www.dropbox.com") {
		t.Error("Dropbox stays closed")
	}
}

func TestWebFilter(t *testing.T) {
	w, c := website(t, Settings{
		WebFilters: []websites.Filter{{Name: "kids", Block: []string{"claude.ai"}}},
		Policies:   []Policy{{Name: "p", Action: api.PolicyActionAllow, Tls: api.PolicyTlsOpen, WebFilter: "kids"}},
	}, true, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "website") })
	if code, _ := ask(t, c, "GET", "https://claude.ai/", ""); code != 0 {
		t.Error("a blocked website passes")
	}
	if r := <-w.proxy.reports; r.Result != api.DecryptionResultStopped || r.Reason != reasonWebsite+websites.ReasonBlocked || !r.Decision.Log {
		t.Errorf("%+v", r)
	}
	if _, got := ask(t, c, "GET", "https://www.google.com/", ""); got != "website" {
		t.Errorf("another website: %q", got)
	}
}
