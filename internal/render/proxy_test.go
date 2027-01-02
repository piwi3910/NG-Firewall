package render

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func server(address string) []api.PublishedServer {
	return []api.PublishedServer{{Name: "one", Address: address, Port: 80}}
}

func publishing(services ...api.PublishedService) model.Config {
	c := model.Config{
		Zones: []api.Zone{
			{Name: "outside", Interfaces: []string{"wan0"}},
			{Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}},
		},
		Addresses:    []api.Address{{Name: "office", Type: "static"}, {Name: "pods", Type: "dynamic"}},
		Acme:         &api.Acme{AcceptTerms: model.Ptr(true)},
		Certificates: &[]api.Certificate{{Name: "web", Domains: []string{"example.com", "*.example.com"}, Challenge: "http", Zone: model.Ptr("outside")}},
	}
	c.PublishedServices = &services
	return c
}

var contents = objects.Contents{
	"office": {ipset.FromPrefix(prefix("198.51.100.0/24")), ipset.FromPrefix(prefix("2001:db8::/32"))},
	"pods":   {mustRange("10.1.0.4-10.1.0.6")},
}

// accepted lets HAProxy itself judge the configuration, where it is installed.
func accepted(t *testing.T, c model.Config) string {
	t.Helper()
	r := Rendered{Files: map[string]File{}}
	proxy(&r, c, contents)
	text := r.Files[ProxyFile].Content
	if _, err := exec.LookPath("haproxy"); err != nil {
		t.Log("haproxy is not installed, so it did not check the file")
		return text
	}
	dir := t.TempDir()
	if err := certs.New(dir, nil, nil).Prepare(c); err != nil {
		t.Fatal(err)
	}
	visitors := filepath.Join(dir, "visitors.map")
	if err := os.WriteFile(visitors, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	move := strings.NewReplacer(GeneratedDir, dir, CertificateDir, dir, VisitorFile, visitors)
	for path, f := range r.Files {
		if err := os.WriteFile(move.Replace(path), []byte(move.Replace(f.Content)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("haproxy", "-c", "-q", "-f", filepath.Join(dir, "haproxy.cfg")).CombinedOutput(); err != nil || len(out) > 0 {
		t.Fatalf("haproxy: %v\n%s\n%s", err, out, text)
	}
	return text
}

func TestEveryModeIsAcceptedByHAProxy(t *testing.T) {
	verify, none, least, source := api.PublishedServiceServerTls("verify"), api.PublishedServiceServerTls("no-verify"), api.PublishedServiceBalance("least-connections"), api.PublishedServiceBalance("source")
	text := accepted(t, publishing(
		api.PublishedService{Name: "shop", From: []string{"outside", "inside"}, Mode: "https", Port: 443, Certificate: model.Ptr("web"), HostNames: &[]string{"Shop.example.com", "*.example.com"},
			RedirectHttp: model.Ptr(true), Sticky: model.Ptr(true), HealthPath: model.Ptr("/health?full=1"), ServerTls: &verify, Balance: &least, Log: model.Ptr(true),
			Servers: []api.PublishedServer{{Name: "a", Address: "nas.home.arpa", Port: 8443, Weight: model.Ptr(3)}, {Name: "b", Address: "2001:db8::5", Port: 8443, Backup: model.Ptr(true)}, {Name: "c", Address: "10.0.0.1", Port: 1, Disabled: model.Ptr(true)}}},
		api.PublishedService{Name: "admin", From: []string{"outside"}, Mode: "https", Port: 443, Certificate: model.Ptr("web"), HostNames: &[]string{"shop.example.com"}, Path: model.Ptr("/admin/"), Sources: &[]string{"office"}, Servers: server("pods")},
		api.PublishedService{Name: "plain", From: []string{"outside"}, Mode: "http", Port: 80, Servers: server("10.0.0.2")},
		api.PublishedService{Name: "vault", From: []string{"outside"}, Mode: "tls-passthrough", Port: 8443, HostNames: &[]string{"vault.example.com"}, Sources: &[]string{"office"}, Log: model.Ptr(true), Servers: server("10.0.0.3")},
		api.PublishedService{Name: "imap", From: []string{"outside"}, Mode: "tls", Port: 993, Certificate: model.Ptr("web"), ServerTls: &none, Balance: &source, Servers: server("10.0.0.4")},
		api.PublishedService{Name: "git", From: []string{"outside"}, Mode: "tcp", Port: 2222, Sources: &[]string{"office"}, Servers: server("10.0.0.5")},
	))
	for _, want := range []string{"one-10.1.0.4 10.1.0.4:80", "one-10.1.0.6 10.1.0.6:80", "server b [2001:db8::5]:8443", "strict-sni"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing", want)
		}
	}
	// The most exact match decides, whatever the order in the configuration.
	order := regexp.MustCompile(`str\((\w+)\) if !\{ var\(txn.svc\)`).FindAllStringSubmatch(text[strings.Index(text, "# Zone outside, any address, port 443"):], 3)
	if len(order) != 3 || order[0][1] != "admin" || order[1][1] != "shop" || order[2][1] != "shop" {
		t.Errorf("order: %v", order)
	}
}

func TestZonesDoNotShareAListener(t *testing.T) {
	c := publishing(
		api.PublishedService{Name: "public", From: []string{"outside"}, Mode: "http", Port: 8080, HostNames: &[]string{"a.example.com"}, Servers: server("10.0.0.1")},
		api.PublishedService{Name: "private", From: []string{"inside"}, Mode: "http", Port: 8080, HostNames: &[]string{"b.example.com"}, Servers: server("10.0.0.2")},
	)
	ls := model.Listeners(c)
	if len(ls) != 2 || ls[0].Local == ls[1].Local || len(ls[0].Services) != 1 || len(ls[1].Services) != 1 {
		t.Fatalf("listeners: %+v", ls)
	}
	before := map[string]int{ls[0].Zone: ls[0].Local, ls[1].Zone: ls[1].Local}
	*c.PublishedServices = append(*c.PublishedServices, api.PublishedService{Name: "more", From: []string{"outside", "inside"}, Mode: "tcp", Port: 25, Servers: server("10.0.0.3")})
	for _, l := range model.Listeners(c) {
		if l.Port == 8080 && before[l.Zone] != l.Local {
			t.Errorf("the port of %s changed", l.Zone)
		}
	}
}

func TestRedirectRules(t *testing.T) {
	c := publishing(
		api.PublishedService{Name: "web", From: []string{"outside", "inside"}, Mode: "https", Port: 443, Certificate: model.Ptr("web"), Servers: server("10.0.0.1")},
		api.PublishedService{Name: "one", From: []string{"outside"}, Address: model.Ptr("203.0.113.9"), Mode: "tcp", Port: 25, Sources: &[]string{"office"}, Servers: server("10.0.0.1")},
	)
	got := regexp.MustCompile(`redirect to :2\d{4}`).ReplaceAllString(strings.Join(proxyRedirects(c), "\n"), "redirect")
	want := `iifname { "wan0" } ip daddr 203.0.113.9 ip saddr @a4_office tcp dport 25 counter name policy_one redirect
iifname { "lan0" } fib daddr type local tcp dport 443 counter name policy_web redirect
iifname { "wan0" } fib daddr type local tcp dport 443 counter name policy_web redirect
iifname { "wan0" } fib daddr type local tcp dport 80 redirect`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	// On port 443, the web interface keeps the own address of the interface.
	c.System.WebPort = model.Ptr(443)
	if got := strings.Join(proxyRedirects(c), "\n"); !strings.Contains(got, `iifname { "lan0" } fib daddr type local fib daddr . iif type != local tcp dport 443 counter`) {
		t.Errorf("the web interface is gone:\n%s", got)
	}
	// The authority is not in the sources of the only service on port 80.
	c = publishing(api.PublishedService{Name: "web", From: []string{"outside"}, Mode: "http", Port: 80, Sources: &[]string{"office"}, Servers: server("10.0.0.1")})
	if got := proxyRedirects(c); len(got) != 3 || !strings.HasSuffix(got[2], fmt.Sprintf(`iifname { "wan0" } fib daddr type local tcp dport 80 redirect to :%d`, model.ChallengePort)) {
		t.Errorf("the authority does not come in: %q", got)
	}
	// The authority comes in on port 443 everywhere but where the web interface is.
	c = model.Config{Zones: c.Zones, Certificates: &[]api.Certificate{{Name: "a", Challenge: "tls-alpn", Zone: model.Ptr("outside")}, {Name: "b", Challenge: "tls-alpn", Zone: model.Ptr("inside")}}}
	if got, want := strings.Join(proxyRedirects(c), "\n"), fmt.Sprintf(`iifname { "wan0" } fib daddr type local tcp dport 443 redirect to :%[1]d
iifname { "lan0" } fib daddr type local fib daddr . iif type != local tcp dport 443 redirect to :%[1]d`, model.TLSChallengePort); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if len(proxyRedirects(model.Config{})) != 0 || len(proxyInput(model.Config{})) != 0 {
		t.Error("rules without a published service")
	}
}

// The rules for a path must hold however somebody writes it.
func TestPathsAreComparedAsServersReadThem(t *testing.T) {
	if _, err := exec.LookPath("haproxy"); err != nil {
		t.Skip("haproxy is not installed")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "http")
	conf := fmt.Sprintf(`defaults
    mode http
    timeout client 5s
    timeout connect 5s
    timeout server 5s
frontend f
    bind unix@%s
    http-request set-var(txn.host) %s
    http-request set-var(txn.path) %s
    http-request return status 200 content-type text/plain lf-string "%%[var(txn.host)] %%[var(txn.path)]"
`, socket, cleanHost, cleanPath)
	if err := os.WriteFile(filepath.Join(dir, "cfg"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	cmd := exec.CommandContext(t.Context(), "haproxy", "-db", "-f", filepath.Join(dir, "cfg"))
	cmd.Stdout, cmd.Stderr = &said, &said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ask := func(path string) string {
		c, err := net.Dial("unix", socket)
		for range 100 {
			if err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
			c, err = net.Dial("unix", socket)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: Shop.example.com.:443\r\nConnection: close\r\n\r\n", path)
		b, _ := io.ReadAll(c)
		_, body, _ := strings.Cut(string(b), "\r\n\r\n")
		return body
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(said.String())
		}
	}()
	for path, want := range map[string]string{
		"/admin": "/admin", "/admin/x?y=/../": "/admin/x", "/%61dmin/x": "/admin/x", "//admin///x": "/admin/x",
		"/./admin/x": "/admin/x", "/././/./admin": "/admin", "/admin;a=b/x": "/admin/x", "/;/admin": "/admin", "/%2f%2e/admin": "/admin",
		"/shop/..;/admin": "/shop/../admin", "/shop%5c..%5cadmin": "/shop/../admin", "/a.b/.well-known/c": "/a.b/.well-known/c", "/": "/",
		"/%zz/../admin": "",
	} {
		if got := ask(path); got != "shop.example.com "+want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestNothingRunsWithoutServices(t *testing.T) {
	c := publishing(api.PublishedService{Name: "off", Disabled: model.Ptr(true), From: []string{"outside"}, Mode: "http", Port: 80, Servers: server("10.0.0.1")})
	r := Rendered{Files: map[string]File{}}
	proxy(&r, c, nil)
	if len(r.Files) != 0 || len(r.Units) != 0 {
		t.Errorf("%+v", r)
	}
}

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func mustRange(s string) ipset.Range {
	r, err := ipset.Parse(s)
	if err != nil {
		panic(err)
	}
	return r
}

func TestProtectedServicesAreInspected(t *testing.T) {
	block := api.WebFirewallModeBlock
	shop := api.PublishedService{Name: "shop", From: []string{"outside"}, Mode: "https", Port: 443, Certificate: model.Ptr("web"), HostNames: &[]string{"shop.example.com"},
		RedirectHttp: model.Ptr(true), Protection: &api.WebFirewallProtection{Mode: &block}, Servers: server("10.0.0.1")}
	c := publishing(shop, api.PublishedService{Name: "open", From: []string{"outside"}, Mode: "https", Port: 443, Certificate: model.Ptr("web"), HostNames: &[]string{"open.example.com"}, Servers: server("10.0.0.2")})
	text := accepted(t, c)
	for _, want := range []string{"use_backend inspect if { var(txn.svc) -m str shop }", "server without 127.0.0.1:28005 backup", "http-request del-header X-Ngfw-Source\n    option"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	deny := api.WebFirewallOnFailureDeny
	c.WebFirewall = &api.WebFirewall{OnFailure: &deny}
	if strings.Contains(accepted(t, c), "server without") {
		t.Error("requests go around the inspection")
	}
	r := Rendered{Files: map[string]File{}}
	proxy(&r, c, contents)
	if len(r.Units) != 2 || r.Units[0].Name != WebFirewallUnit || !strings.Contains(r.Files[WebFirewallFile].Content, `"level": 1`) {
		t.Errorf("units: %+v", r.Units)
	}

	shop.Protection.Mode = nil
	c.PublishedServices = &[]api.PublishedService{shop}
	r = Rendered{Files: map[string]File{}}
	proxy(&r, c, contents)
	if _, ok := r.Files[WebFirewallFile]; ok || len(r.Units) != 1 || strings.Contains(r.Files[ProxyFile].Content, "inspect") {
		t.Error("the inspection runs for nothing")
	}
}

func proxyRedirects(c model.Config) []string {
	return (&nft{c: c, vrfOf: model.VrfOf(c), macs: map[string]bool{}}).proxyRedirects()
}
