package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// reply is a server that knows one password.
func reply(wire, secret []byte) []byte {
	q, err := radius.Parse(wire, secret)
	if err != nil {
		return nil
	}
	r := q.Response(radius.CodeAccessReject)
	if at, ok := signature(wire); ok && string(sign(wire, secret, at)) == string(wire[at:at+16]) && rfc2865.UserPassword_GetString(q) == "right one" {
		r.Code = radius.CodeAccessAccept
		_ = rfc2865.FilterID_AddString(r, "it")
	}
	_ = rfc2869.MessageAuthenticator_Set(r, make([]byte, 16))
	b, _ := r.MarshalBinary()
	at, _ := signature(b)
	_ = rfc2869.MessageAuthenticator_Set(r, sign(b, secret, at))
	b, _ = r.Encode()
	return b
}

func udpServer(t *testing.T, secret string) (port int) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if secret == "" {
				continue // it never answers
			}
			if b := reply(buf[:n], []byte(secret)); b != nil {
				_, _ = conn.WriteTo(b, from)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func radSecServer(t *testing.T, secret string) (port int, cert string) {
	t.Helper()
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS()
	t.Cleanup(web.Close)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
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
				b := make([]byte, 4096)
				if _, err := io.ReadFull(c, b[:4]); err != nil {
					return
				}
				n := int(b[2])<<8 | int(b[3])
				_, _ = io.ReadFull(c, b[4:n])
				r := reply(b[:n], []byte(secret))
				// In two parts, as a network may deliver it.
				_, _ = c.Write(r[:3])
				time.Sleep(10 * time.Millisecond)
				_, _ = c.Write(r[3:])
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, base64.StdEncoding.EncodeToString(web.Certificate().Raw)
}

func withServers(use bool, servers ...api.RadiusServer) func(*model.Config) {
	return func(c *model.Config) {
		names := []string{}
		for i := range servers {
			servers[i].Address = "127.0.0.1"
			names = append(names, servers[i].Name)
		}
		c.RadiusServers = &servers
		if use {
			c.Radius = &api.Radius{Use: model.Ptr(api.RadiusUseRemote), Servers: &names}
		}
	}
}

func TestRadiusServers(t *testing.T) {
	quiet, good := udpServer(t, ""), udpServer(t, "shared")
	a := start(t, api.Provider{Name: "office", Type: api.ProviderTypeRadius}, withServers(true,
		api.RadiusServer{Name: "first", Port: &quiet, Secret: model.Ptr("shared"), TimeoutSeconds: model.Ptr(1)},
		api.RadiusServer{Name: "second", Port: &good, Secret: model.Ptr("shared")}))
	began := time.Now()
	attempt{"bob", "right one", nil, "bob", []string{"helpers"}}.check(t, a)
	if d := time.Since(began); d < time.Second || d > 4*time.Second {
		t.Errorf("going on to the second server took %v", d)
	}
	// Now it knows which one is silent.
	began = time.Now()
	attempt{"bob", "wrong one", ErrWrong, "", nil}.check(t, a)
	if d := time.Since(began); d > 900*time.Millisecond {
		t.Errorf("it waited %v for the silent server again", d)
	}
	attempt{"admin", "right one", ErrWrong, "", nil}.check(t, a)
}

// A refusal counts. The next server is only for when one does not answer.
func TestRefusalIsFinal(t *testing.T) {
	strict, other := udpServer(t, "shared"), udpServer(t, "shared")
	calls := 0
	a := start(t, api.Provider{Name: "office", Type: api.ProviderTypeRadius, RadiusServers: &[]string{"one"}}, withServers(false,
		api.RadiusServer{Name: "one", Port: &strict, Secret: model.Ptr("shared")},
		api.RadiusServer{Name: "two", Port: &other, Secret: model.Ptr("shared")}))
	c := a.engine.View()
	for _, s := range model.SignInServers(c, (*c.SignIn.Providers)[0]) {
		calls++
		if s.Name != "one" {
			t.Errorf("it would ask %s", s.Name)
		}
	}
	if calls != 1 {
		t.Errorf("%d servers", calls)
	}
	attempt{"bob", "wrong one", ErrWrong, "", nil}.check(t, a)
	attempt{"bob", "right one", nil, "bob", []string{"helpers"}}.check(t, a)
}

func TestRadSec(t *testing.T) {
	port, cert := radSecServer(t, "radsec")
	tlsOnly := model.Ptr(api.RadiusServerTransportTls)
	p := api.Provider{Name: "office", Type: api.ProviderTypeRadius}
	a := start(t, p, withServers(true, api.RadiusServer{Name: "tls", Port: &port, Transport: tlsOnly, Certificate: &cert}))
	attempt{"bob", "right one", nil, "bob", []string{"helpers"}}.check(t, a)
	attempt{"bob", "wrong one", ErrWrong, "", nil}.check(t, a)

	// Without its authority the server is not trusted, and no password leaves.
	a = start(t, p, withServers(true, api.RadiusServer{Name: "tls", Port: &port, Transport: tlsOnly}))
	attempt{"bob", "right one", ErrDirectory, "", nil}.check(t, a)
	_, err := a.askServer(context.Background(), a.engine.View(), (*a.engine.View().RadiusServers)[0], "bob", "right one")
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Errorf("not because of the certificate: %v", err)
	}
}

func TestTestRadius(t *testing.T) {
	good, quiet := udpServer(t, "shared"), udpServer(t, "")
	a := start(t, api.Provider{Name: "x", Type: api.ProviderTypeRadius, Server: model.Ptr("127.0.0.1"), Secret: model.Ptr("x")}, nil)
	ask := func(port int, secret, name, password string) api.RadiusTest {
		return a.TestRadius(context.Background(), a.engine.View(), api.RadiusServer{Name: "s", Address: "127.0.0.1", Port: &port, Secret: &secret, TimeoutSeconds: model.Ptr(1)}, name, password)
	}
	if r := ask(good, "shared", "", ""); !r.Answered || r.Accepted || !strings.Contains(r.Message, "secret is right") || r.Milliseconds == nil {
		t.Errorf("made up: %+v", r)
	}
	if r := ask(good, "shared", "bob", "right one"); !r.Accepted || len(model.List(r.Groups)) != 1 {
		t.Errorf("right: %+v", r)
	}
	if r := ask(good, "shared", "bob", "wrong"); !r.Answered || r.Accepted {
		t.Errorf("wrong: %+v", r)
	}
	if r := ask(good, "other", "", ""); r.Answered || !strings.Contains(r.Message, "No valid answer") {
		t.Errorf("another secret: %+v", r)
	}
	if r := ask(quiet, "shared", "", ""); r.Answered {
		t.Errorf("silent: %+v", r)
	}
}
