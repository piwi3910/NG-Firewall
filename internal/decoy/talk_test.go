package decoy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// meet lets a client talk to the service of a port over a real connection.
func meet(t *testing.T, port int, client func(net.Conn)) []string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := net.Dial("tcp4", l.Addr().String())
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		client(c)
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return talk(c, port)
}

func TestTalk(t *testing.T) {
	say := func(s string) func(net.Conn) {
		return func(c net.Conn) {
			go func() { _, _ = io.Copy(io.Discard, c) }()
			_, _ = io.WriteString(c, s)
			_ = c.(*net.TCPConn).CloseWrite()
			time.Sleep(50 * time.Millisecond)
		}
	}
	get := func(c net.Conn, host string) {
		r, _ := http.NewRequest("GET", "http://"+host+"/admin?password=secret", nil)
		r.SetBasicAuth("boss", "secret")
		r.Header.Set("User-Agent", "scanner\x01/1")
		r.Header.Set("User-Agent", "scanner/1")
		_ = r.Write(c)
		_, _ = http.ReadResponse(bufio.NewReader(c), r)
	}
	for name, x := range map[string]struct {
		port   int
		client func(net.Conn)
		want   []string
	}{
		"ftp":             {21, say("USER bob\r\nPASS secret\r\nQUIT\r\n"), []string{"User bob"}},
		"telnet":          {23, say("\xff\xfd\x01root\r\nsecret\r\nadmin\r\nsecret\r\n"), []string{"User root", "User admin"}},
		"telnet, lf":      {23, say("root\nsecret\nadmin\nsecret\n"), []string{"User root", "User admin"}},
		"telnet, cr nul":  {23, say("root\r\x00\r\x00admin\r\x00secret\r\x00"), []string{"User root", "User admin"}},
		"telnet, long":    {23, say("root\r\n" + strings.Repeat("secret", 60) + "\r\n"), []string{"User root"}},
		"http":            {80, func(c net.Conn) { get(c, "192.0.2.250") }, []string{"GET /admin", "User boss", "Client scanner/1"}},
		"rdp":             {3389, say("\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00Cookie: mstshash=carol\r\n\x01\x00"), []string{"User carol"}},
		"vnc":             {5900, say("RFB 003.008\n"), []string{"Client RFB 003.008"}},
		"smb":             {445, say("\x00\x00\x00\x45secret"), nil},
		"nothing":         {22, say(""), nil},
		"rubbish":         {443, say(strings.Repeat("\xff", 9000)), nil},
		"control letters": {21, say("USER a\x1b[31mb\xe9" + strings.Repeat("x", 300) + "\r\n"), []string{"User " + word("a\x1b[31mb\xe9"+strings.Repeat("x", 300))}},
		"https": {443, func(c net.Conn) {
			s := tls.Client(c, &tls.Config{ServerName: "nas.example.com", InsecureSkipVerify: true})
			get(s, "nas.example.com")
		}, []string{"GET /admin", "User boss", "Client scanner/1", "Server name nas.example.com"}},
		"ssh": {22, func(c net.Conn) {
			_, _, _, _ = ssh.NewClientConn(c, "x", &ssh.ClientConfig{User: "pi", Auth: []ssh.AuthMethod{ssh.Password("secret")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), ClientVersion: "SSH-2.0-test"})
		}, []string{"User pi, password", "Client SSH-2.0-test"}},
		"mysql": {3306, func(c net.Conn) {
			head := make([]byte, 4)
			_, _ = io.ReadFull(c, head)
			hello := make([]byte, int(binary.LittleEndian.Uint16(head)))
			if _, err := io.ReadFull(c, hello); err != nil || hello[0] != 10 || !strings.HasSuffix(string(hello), "mysql_native_password\x00") {
				return
			}
			answer := append(make([]byte, 32), "dora\x00\x14secret"...)
			_, _ = c.Write(append([]byte{byte(len(answer)), 0, 0, 1}, answer...))
			_, _ = io.Copy(io.Discard, c)
		}, []string{"User dora"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := meet(t, x.port, x.client)
			if !slices.Equal(got, x.want) {
				t.Errorf("%q, want %q", got, x.want)
			}
			for _, s := range got {
				if strings.Contains(s, "secret") || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) || len(s) > 2*maxWord {
					t.Errorf("must not be kept: %q", s)
				}
			}
		})
	}
}

func TestHits(t *testing.T) {
	a, b, six := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::9")
	far, trap := netip.MustParseAddr("10.9.9.9"), netip.MustParseAddr("192.0.2.250")
	const mac, other = "02:00:00:00:00:01", "02:00:00:00:00:02"
	dir := t.TempDir()
	m := New(nil)
	m.Keep(dir)
	owners := map[netip.Addr]string{a: mac, six: mac}
	m.Neighbours = func(context.Context) (map[netip.Addr]string, error) { return owners, nil }
	refilled := 0
	m.Fresh = func() { refilled++ }
	hit := func(from netip.Addr, mac string, port int, ago time.Duration) (string, bool) {
		at := time.Now().UTC().Add(-ago)
		return m.connected(Hit{From: from, MAC: mac, Interface: "lan0", Decoy: trap, Port: port, First: at, Last: at})
	}
	id, known := hit(a, mac, 22, 3*time.Hour)
	if known || !m.tried(id, []string{"User root"}) || m.tried(id, []string{"User root"}) {
		t.Error("the first user name is new once")
	}
	if _, known := hit(a, mac, 22, 0); !known {
		t.Error("the same port is known")
	}
	hit(a, mac, 23, 0)
	hit(far, "", 445, 5*time.Hour)
	if refilled != 3 {
		t.Errorf("filled the objects %d times", refilled)
	}
	s := m.Status()
	if len(s.Senders) != 2 || s.Senders[0].Count != 3 || len(s.Senders[0].Hits) != 2 || s.Senders[1].Address != far.String() {
		t.Fatalf("%+v", s)
	}
	check := func(long time.Duration, want ...netip.Addr) {
		t.Helper()
		if got := m.Senders(t.Context(), long); !slices.Equal(got, want) {
			t.Errorf("%v, want %v", got, want)
		}
	}
	check(24*time.Hour, far, a, six)
	check(time.Hour, a, six)
	// The device got another address, and somebody else has its old one.
	owners = map[netip.Addr]string{a: other, b: mac}
	check(time.Hour, b)

	m.Save()
	again := New(nil)
	again.Keep(dir)
	if again.Digest() != m.Digest() {
		t.Error("the hits are not the same after a restart")
	}
	if err := m.Forget("02-00-00-00-00-01"); err != nil {
		t.Fatal(err)
	}
	check(24*time.Hour, far)
	if m.Forget(a.String()) != ErrNotFound {
		t.Error("forgotten twice")
	}
	again.Import(m.Export())
	if n := len(again.Status().Senders); n != 1 {
		t.Errorf("the other member still has %d senders", n)
	}
	if _, known := hit(a, mac, 22, 0); known || m.Status().Senders[0].Count != 1 {
		t.Error("a forgotten sender starts again")
	}
}

func TestHitsAreLimited(t *testing.T) {
	m := New(nil)
	start := time.Now().UTC().Add(-time.Hour)
	for i := range maxHits + 5 {
		at := start.Add(time.Duration(i) * time.Millisecond)
		m.connected(Hit{From: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), Decoy: netip.MustParseAddr("192.0.2.250"), Port: 22, First: at, Last: at})
	}
	if len(m.hits) != maxHits {
		t.Errorf("%d hits", len(m.hits))
	}
	if m.Status().Senders[maxHits-1].Address != "10.0.0.5" {
		t.Error("the oldest did not go first")
	}
}

func TestExempt(t *testing.T) {
	m := New(nil)
	a := netip.MustParseAddr("192.0.2.9")
	m.Contents = func(model.Config) objects.Contents {
		return objects.Contents{"scanner": {ipset.Range{From: a, To: a}}}
	}
	m.Running(model.Config{Decoy: &api.Decoy{Exceptions: &[]string{"scanner"}}})
	if !m.exempt(a) || m.exempt(a.Next()) {
		t.Error("wrong senders are exempt")
	}
}
