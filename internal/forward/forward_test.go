package forward

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// proxies starts a proxy with these settings whose connections go straight to
// the server behind. It returns where a protocol answers.
func proxies(t *testing.T, s Settings, behind string) (*Proxy, func(Protocol) string) {
	t.Helper()
	if s.DataPorts[1] == 0 {
		s.DataPorts = [2]int{38070, 38099}
	}
	s.Zones = []ZoneSettings{{Name: "inside"}}
	p := New(s)
	p.connect = func(ctx context.Context, _ client, host, port string) (net.Conn, error) {
		if host == "nowhere.example" {
			return nil, errNoServer
		}
		if strings.HasSuffix(host, ".example") {
			return new(net.Dialer).DialContext(ctx, "tcp", behind)
		}
		return new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	go func() {
		for q := range p.people.questions {
			p.people.mu.Lock()
			c := p.people.waiting[q.ID]
			p.people.mu.Unlock()
			c <- Answer{ID: q.ID, OK: q.User == "ann" && q.Password == "right", Wrong: q.Password != "right"}
		}
	}()
	web := p.web(t.Context())
	return p, func(k Protocol) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			_ = p.accept(l, 0, k, func(x net.Conn, c client) {
				c.here = netip.MustParseAddr("127.0.0.1")
				x.(*tracked).from = c
				map[Protocol]func(net.Conn, client){Web: web, Socks: p.socks, FTP: p.ftp}[k](x, c)
			})
		}()
		return l.Addr().String()
	}
}

func browser(t *testing.T, proxy, user string) *http.Client {
	u := &url.URL{Scheme: "http", Host: proxy}
	if n, p, ok := strings.Cut(user, ":"); ok {
		u.User = url.UserPassword(n, p)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func fetch(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	r, err := c.Get(u)
	if err != nil {
		return 0, err.Error()
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func TestWeb(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/get" {
			w.Header().Set("Content-Disposition", `attachment; filename="Setup.EXE"`)
		}
		fmt.Fprintf(w, "%s %s auth=%q via=%q", r.Host, r.URL.Path, r.Header.Get("Proxy-Authorization"), r.Header.Get("X-Forwarded-For"))
	}))
	defer site.Close()
	p, at := proxies(t, Settings{Sites: []string{"bad.example", "mixed.example/games", "*/ads/"}, Files: []string{"exe"}, Announce: true, WebPort: 3128}, site.Listener.Addr().String())
	web := at(Web)
	c := browser(t, web, "")
	for u, want := range map[string]int{
		"http://good.example/x": 200, "http://bad.example/": 403, "http://www.BAD.example/": 403, "http://notbad.example/": 200,
		"http://mixed.example/": 200, "http://mixed.example/games/1": 403, "http://mixed.example/x/../games/1": 403, "http://mixed.example//games": 403,
		"http://good.example/ads/1": 403, "http://good.example/a.exe": 403, "http://good.example/a.EXE": 403, "http://good.example/get": 403,
		"http://nowhere.example/": 502,
	} {
		if got, text := fetch(t, c, u); got != want {
			t.Errorf("%s: %d %s", u, got, text)
		}
	}
	if _, text := fetch(t, c, "http://good.example/x"); text != `good.example /x auth="" via=""` {
		t.Error(text)
	}
	if _, text := fetch(t, &http.Client{}, "http://"+web+"/wpad.dat"); !strings.Contains(text, "PROXY 127.0.0.1:3128") {
		t.Error(text)
	}
	// A tunnel, and one to a site that is not allowed.
	for host, want := range map[string]string{"good.example:443": "200", "bad.example:443": "403"} {
		x, err := net.Dial("tcp", web)
		if err != nil {
			t.Fatal(err)
		}
		// The client does not wait for the answer.
		fmt.Fprintf(x, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nGET /in HTTP/1.0\r\nHost: t\r\n\r\n", host, host)
		b, _ := io.ReadAll(x)
		if !strings.HasPrefix(string(b), "HTTP/1.1 "+want) || want == "200" && !strings.Contains(string(b), "t /in") {
			t.Errorf("%s: %s", host, b)
		}
		_ = x.Close()
	}
	if s := p.Status(); s.Refused < 9 || len(s.Clients) != 1 || s.Total[Web] == 0 {
		t.Errorf("got %+v", s)
	}
}

func TestSignIn(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Proxy-Authorization")+"in")
	}))
	defer site.Close()
	p, at := proxies(t, Settings{SignIn: true}, site.Listener.Addr().String())
	web, socks := at(Web), at(Socks)
	old := []byte("\x04\x01\x00\x50\x00\x00\x00\x01\x00good.example\x00")
	if got := say(t, socks, old, 8); got[1] != 91 {
		t.Errorf("SOCKS 4 without signing in: %v", got)
	}
	for who, want := range map[string]int{"": 407, "ann:wrong": 407} {
		if got, _ := fetch(t, browser(t, web, who), "http://good.example/"); got != want {
			t.Errorf("%q: %d", who, got)
		}
	}
	if got, text := fetch(t, browser(t, web, "ann:right"), "http://good.example/"); got != 200 || text != "in" {
		t.Errorf("%d %s", got, text)
	}
	if p.Status().Clients[0].User != "ann" {
		t.Errorf("got %+v", p.Status())
	}
	if got := say(t, socks, old, 8); got[1] != 90 {
		t.Errorf("SOCKS 4 after signing in: %v", got)
	}
	if got := say(t, socks, []byte("\x05\x01\x00"), 2); got[1] != 0xff {
		t.Errorf("SOCKS 5 without a password: %v", got)
	}
	if got := say(t, socks, []byte("\x05\x01\x02\x01\x03ann\x05wrong"), 4); got[3] == 0 {
		t.Errorf("SOCKS 5 with a wrong password: %v", got)
	}
	if got := say(t, socks, []byte("\x05\x01\x02\x01\x03ann\x05right\x05\x01\x00\x03\x0cgood.example\x00\x50"), 14); got[3] != 0 || got[5] != 0 {
		t.Errorf("SOCKS 5: %v", got)
	}
}

// say sends bytes and reads the answer.
func say(t *testing.T, to string, text []byte, n int) []byte {
	t.Helper()
	x, err := net.Dial("tcp", to)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	_ = x.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = x.Write(text)
	out := make([]byte, n)
	if _, err := io.ReadFull(x, out); err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return out
}

func TestSocksRefusals(t *testing.T) {
	_, at := proxies(t, Settings{Sites: []string{"bad.example"}}, "127.0.0.1:1")
	socks := at(Socks)
	for text, want := range map[string]byte{
		"\x01\x00\x03\x0bbad.example\x00\x50": socksNotAllowed, "\x01\x00\x03\x0fnowhere.example\x00\x50": socksNoHost,
		"\x02\x00\x01\x7f\x00\x00\x01\x00\x50": socksNoCommand, "\x03\x00\x01\x00\x00\x00\x00\x00\x00": socksNoCommand,
	} {
		if got := say(t, socks, []byte("\x05\x01\x00\x05"+text), 12); got[3] != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// ftpd is a small FTP server with one file.
func ftpd(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			x, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer x.Close()
				var data net.Listener
				fmt.Fprint(x, "220-Hello\r\n220 there\r\n")
				for b := bufio.NewScanner(x); b.Scan(); {
					verb, rest, _ := strings.Cut(b.Text(), " ")
					switch verb {
					case "USER":
						fmt.Fprint(x, "331 Password\r\n")
					case "PASS":
						fmt.Fprint(x, "230 In\r\n")
					case "EPSV":
						data, _ = net.Listen("tcp", "127.0.0.1:0")
						fmt.Fprintf(x, "229 Here (|||%d|)\r\n", data.Addr().(*net.TCPAddr).Port)
					case "RETR", "STOR", "LIST":
						fmt.Fprint(x, "150 Coming\r\n")
						d, _ := data.Accept()
						if verb == "STOR" {
							_, _ = io.Copy(io.Discard, d)
						} else {
							fmt.Fprint(d, "file "+rest)
						}
						_, _ = d.Close(), data.Close()
						fmt.Fprint(x, "226 Done\r\n")
					case "QUIT":
						fmt.Fprint(x, "221 Bye\r\n")
						return
					default:
						fmt.Fprint(x, "200 Good\r\n")
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestFTP(t *testing.T) {
	behind := ftpd(t)
	_, at := proxies(t, Settings{Files: []string{"exe"}, Sites: []string{"bad.example"}, ReadOnly: true}, behind)
	web := at(Web)
	get := func(u string) string {
		x, err := net.Dial("tcp", web)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Close()
		fmt.Fprintf(x, "GET %s HTTP/1.0\r\n\r\n", u)
		b, _ := io.ReadAll(x)
		return string(b)
	}
	if got := get("ftp://files.example/a/b.txt"); !strings.Contains(got, " 200 OK") || !strings.HasSuffix(got, "file a/b.txt") {
		t.Error(got)
	}
	if got := get("ftp://files.example/b.exe"); !strings.Contains(got, " 403 ") {
		t.Errorf("a program came through: %s", got)
	}
	x, err := net.Dial("tcp", at(FTP))
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	_ = x.SetDeadline(time.Now().Add(10 * time.Second))
	b := bufio.NewReader(x)
	read := func() string { s, _ := b.ReadString('\n'); return strings.TrimSpace(s) }
	ask := func(s, want string) string {
		t.Helper()
		fmt.Fprint(x, s+"\r\n")
		got := read()
		if !strings.HasPrefix(got, want) {
			t.Errorf("%s: %s", s, got)
		}
		return got
	}
	read()
	ask("PASS x", "530")
	ask("USER me@bad.example", "530")
	ask("USER me@files.example", "331")
	ask("PASS x", "230")
	ask("AUTH TLS", "502")
	ask("PORT 192,0,2,1,18,52", "501")
	ask("RETR a.txt", "425")
	ask("STOR a.txt", "550")
	ask("RETR a.exe", "550")
	a, ok := sixNumbers(ask("PASV", "227")[3:])
	if !ok {
		t.Fatal("no port")
	}
	d, err := net.Dial("tcp", a.String())
	if err != nil {
		t.Fatal(err)
	}
	ask("RETR a.txt", "150")
	got, _ := io.ReadAll(d)
	if string(got) != "file a.txt" || !strings.HasPrefix(read(), "226") {
		t.Errorf("got %q", got)
	}
	// The other way round: the client waits for the file.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	n := l.Addr().(*net.TCPAddr).Port
	ask(fmt.Sprintf("PORT 127,0,0,1,%d,%d", n>>8, n&255), "200")
	ask("LIST", "150")
	if d, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
	if got, _ = io.ReadAll(d); string(got) != "file " {
		t.Errorf("got %q", got)
	}
	read()
	ask("QUIT", "221")
}

func TestUsable(t *testing.T) {
	for a, want := range map[string]bool{"192.0.2.1": true, "2001:db8::1": true, "127.0.0.1": false, "::1": false, "0.0.0.0": false, "169.254.169.254": false, "fe80::1": false, "224.0.0.1": false, "255.255.255.255": false} {
		if usable(netip.MustParseAddr(a)) != want {
			t.Error(a)
		}
	}
}

func TestQuestionsReachTheService(t *testing.T) {
	p := New(Settings{})
	s := httptest.NewServer(p.handler())
	defer s.Close()
	go func() {
		r, err := http.Get(s.URL + "/questions")
		if err != nil {
			return
		}
		defer r.Body.Close()
		_, _ = bufio.NewReader(r.Body).ReadString('\n')
		a, err := http.Post(s.URL+"/answer", "application/json", strings.NewReader(`{"id":1,"ok":true}`))
		if err == nil {
			_ = a.Body.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := p.people.check(ctx, netip.MustParseAddr("192.0.2.1"), "ann", "x"); err != nil {
		t.Error(err)
	}
}
