package decoy

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/strong"
)

const (
	// A client gets to send so much, and not more.
	maxBytes = 64 << 10
	maxWord  = 120
	// So many user names count in one connection.
	maxLogins = 6

	sshVersion = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
)

// limited ends a connection that sends too much.
type limited struct {
	net.Conn
	left int
}

func (l *limited) Read(b []byte) (int, error) {
	if l.left <= 0 {
		return 0, io.EOF
	}
	n, err := l.Conn.Read(b[:min(len(b), l.left)])
	l.left -= n
	return n, err
}

// word makes something from a stranger fit for a log: short, on one line, and
// without what a terminal could take for a command.
func word(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, strings.TrimSpace(s[:min(len(s), 4*maxWord)]))
	if len(s) > maxWord {
		s = s[:maxWord] + "..."
	}
	return s
}

// talk plays the service of a port for a while, and returns what the client
// tried. Passwords are left out, because somebody who came by mistake can have
// typed a real one.
func talk(c net.Conn, port int) []string {
	c = &limited{c, maxBytes}
	switch port {
	case 21:
		return ftp(c)
	case 22:
		return secureShell(c)
	case 23:
		return telnet(c)
	case 80, 8080:
		return web(c)
	case 443:
		return secureWeb(c)
	case 3306:
		return mysql(c)
	case 3389:
		return remoteDesktop(c)
	case 5900:
		return vnc(c)
	}
	// What the others say first depends on the client, and has nothing to show.
	_, _ = io.CopyN(io.Discard, c, 512)
	return nil
}

func user(name string) string { return "User " + word(name) }

func ftp(c net.Conn) (out []string) {
	_, _ = io.WriteString(c, "220 (vsFTPd 3.0.5)\r\n")
	r := bufio.NewReaderSize(c, 1024)
	for range 2 * maxLogins {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return out
		}
		verb, rest, _ := strings.Cut(strings.TrimSpace(string(line)), " ")
		answer := "530 Please login with USER and PASS."
		switch strings.ToUpper(verb) {
		case "USER":
			out, answer = append(out, user(rest)), "331 Please specify the password."
		case "PASS":
			answer = "530 Login incorrect."
		case "QUIT":
			_, _ = io.WriteString(c, "221 Goodbye.\r\n")
			return out
		}
		if _, err := io.WriteString(c, answer+"\r\n"); err != nil {
			return out
		}
	}
	return out
}

// keys are made once, when somebody connects.
var hostKey = sync.OnceValues(func() (ssh.Signer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
})

var webCertificate = sync.OnceValues(func() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(time.Now().Unix()), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-90 * 24 * time.Hour), NotAfter: time.Now().Add(10 * 365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
})

func secureShell(c net.Conn) (out []string) {
	key, err := hostKey()
	if err != nil {
		return nil
	}
	client := ""
	seen := func(m ssh.ConnMetadata, how string) {
		client = string(m.ClientVersion())
		if how != "" {
			how = ", " + how
		}
		out = append(out, user(m.User())+how)
	}
	conf := &ssh.ServerConfig{ServerVersion: sshVersion, MaxAuthTries: maxLogins,
		PasswordCallback: func(m ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			seen(m, "password")
			return nil, errors.New("no")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			seen(m, "key "+ssh.FingerprintSHA256(k))
			return nil, errors.New("no")
		},
	}
	conf.AddHostKey(key)
	// Nobody gets in, so this always ends with an error.
	_, _, _, _ = ssh.NewServerConn(c, conf)
	if client != "" {
		out = append(out, "Client "+word(client))
	}
	return out
}

// terminal reads lines from a Telnet client, without the commands of the protocol.
type terminal struct {
	*bufio.Reader
	// ended is set after a carriage return. What belongs to it must not count
	// as the next line, or a password is taken for a name.
	ended bool
}

func (t *terminal) line() (string, error) {
	var out []byte
	for len(out) < 256 {
		b, err := t.ReadByte()
		if err != nil {
			return "", err
		}
		rest := t.ended && (b == '\n' || b == 0)
		t.ended = b == '\r'
		switch {
		case rest:
		case b == 255: // a command, mostly with one more byte
			next, err := t.ReadByte()
			if err != nil {
				return "", err
			}
			if next >= 251 && next <= 254 {
				_, _ = t.ReadByte()
			}
		case b == '\n' || b == '\r':
			return string(out), nil
		case b != 0:
			out = append(out, b)
		}
	}
	return "", errors.New("the line is too long")
}

func telnet(c net.Conn) (out []string) {
	r := &terminal{Reader: bufio.NewReader(c)}
	for range maxLogins / 2 {
		_, _ = io.WriteString(c, "login: ")
		name, err := r.line()
		if err != nil {
			return out
		}
		if strings.TrimSpace(name) == "" {
			continue
		}
		out = append(out, user(name))
		_, _ = io.WriteString(c, "Password: ")
		if _, err := r.line(); err != nil {
			return out
		}
		_, _ = io.WriteString(c, "\r\nLogin incorrect\r\n")
	}
	return out
}

func web(c net.Conn) []string {
	r, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return nil
	}
	// What comes after the ? can have a password in it.
	out := []string{word(r.Method + " " + r.URL.Path)}
	if name, _, ok := r.BasicAuth(); ok {
		out = append(out, user(name))
	}
	if a := r.UserAgent(); a != "" {
		out = append(out, "Client "+word(a))
	}
	const page = "<html><head><title>401 Authorization Required</title></head><body><center><h1>401 Authorization Required</h1></center><hr><center>nginx</center></body></html>\r\n"
	_, _ = fmt.Fprintf(c, "HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\nDate: %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\nWWW-Authenticate: Basic realm=\"Administration\"\r\n\r\n%s",
		time.Now().UTC().Format(http.TimeFormat), len(page), page)
	return out
}

func secureWeb(c net.Conn) (out []string) {
	name := ""
	t := tls.Server(c, strong.Server(&tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name = h.ServerName
		return webCertificate()
	}}))
	if t.Handshake() == nil {
		out = web(t)
		_ = t.Close()
	}
	if name != "" {
		out = append(out, "Server name "+word(name))
	}
	return out
}

// mysql says hello like a server without TLS, so the client sends the name of
// its user.
func mysql(c net.Conn) []string {
	salt := make([]byte, 20)
	_, _ = rand.Read(salt)
	for i := range salt {
		salt[i] = salt[i]%94 + 33
	}
	hello := append([]byte{10}, "8.0.36\x00"...)
	hello = append(hello, 11, 0, 0, 0)
	hello = append(append(hello, salt[:8]...), 0)
	// Protocol 4.1, secure passwords and named methods.
	hello = append(hello, 0x01, 0x82, 33, 2, 0, 0x08, 0, 21)
	hello = append(hello, make([]byte, 10)...)
	hello = append(append(hello, salt[8:]...), 0)
	hello = append(hello, "mysql_native_password\x00"...)
	packet := func(n byte, b []byte) { _, _ = c.Write(append([]byte{byte(len(b)), byte(len(b) >> 8), 0, n}, b...)) }
	packet(0, hello)
	head := make([]byte, 36)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil
	}
	name, err := bufio.NewReaderSize(io.LimitReader(c, 256), 256).ReadSlice(0)
	if err != nil {
		return nil
	}
	who := strings.TrimSuffix(string(name), "\x00")
	packet(2, append([]byte{0xff, 0x15, 0x04}, "#28000Access denied for user '"+word(who)+"'"...))
	return []string{user(who)}
}

// remoteDesktop reads the name that many clients send before anything else.
func remoteDesktop(c net.Conn) []string {
	b := make([]byte, 512)
	n, _ := c.Read(b)
	_, name, ok := bytes.Cut(b[:n], []byte("Cookie: mstshash="))
	if !ok {
		return nil
	}
	name, _, _ = bytes.Cut(name, []byte("\r\n"))
	return []string{user(string(name))}
}

func vnc(c net.Conn) []string {
	_, _ = io.WriteString(c, "RFB 003.008\n")
	b := make([]byte, 12)
	if _, err := io.ReadFull(c, b); err != nil || !bytes.HasPrefix(b, []byte("RFB ")) {
		return nil
	}
	return []string{"Client " + word(string(b))}
}
