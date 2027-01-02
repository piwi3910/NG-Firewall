package auth

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"layeh.com/radius"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// remoteTime is for all servers of a list together. Programs that ask for a
	// password wait a little longer than this.
	remoteTime    = 20 * time.Second
	serverTime    = 5 * time.Second
	radSecSecret  = "radsec" // RFC 6614
	forgetSilence = time.Minute
)

// silent remembers which servers did not answer, so that not every sign-in waits for them.
type silent struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (s *silent) is(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.until[name])
}

func (s *silent) set(name string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = map[string]time.Time{}
	}
	delete(s.until, name)
	if on {
		s.until[name] = time.Now().Add(forgetSilence)
	}
}

// askServers asks the servers in their order, until one answers. Those that were silent
// a moment ago come last.
func (a *Auth) askServers(ctx context.Context, c model.Config, servers []api.RadiusServer, name, password string) (account, error) {
	var first, last []api.RadiusServer
	for _, s := range servers {
		if a.silent.is(s.Name) {
			last = append(last, s)
		} else {
			first = append(first, s)
		}
	}
	out := errors.New("no RADIUS server is chosen")
	for _, s := range append(first, last...) {
		who, err := a.askServer(ctx, c, s, name, password)
		var wrong *noAnswer
		if !errors.As(err, &wrong) {
			a.silent.set(s.Name, false)
			return who, err
		}
		slog.Warn("a RADIUS server does not work", "server", s.Name, "error", err)
		a.silent.set(s.Name, true)
		out = err
		if ctx.Err() != nil {
			break
		}
	}
	return account{}, out
}

// noAnswer says why a server gave no valid answer.
type noAnswer struct{ error }

func (e *noAnswer) Unwrap() error { return e.error }

func (a *Auth) askServer(ctx context.Context, c model.Config, s api.RadiusServer, name, password string) (account, error) {
	limit := serverTime
	if s.TimeoutSeconds != nil {
		limit = time.Duration(*s.TimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	port, _ := model.RadiusPorts(s)
	at := radiusAt{address: net.JoinHostPort(s.Address, strconv.Itoa(port)), secret: model.Str(s.Secret)}
	if model.RadiusTLS(s) {
		if at.secret == "" {
			at.secret = radSecSecret
		}
		var err error
		if at.tls, err = trusting(s.Address, model.Str(s.Certificate)); err != nil {
			return account{}, &noAnswer{err}
		}
		if n := model.Str(s.ClientCertificate); n != "" {
			own, err := a.engine.ClientCertificate(c, n)
			if err != nil {
				return account{}, &noAnswer{err}
			}
			at.tls.Certificates = []tls.Certificate{own}
		}
	}
	who, err := askRADIUS(ctx, at, c.System.Hostname, name, password)
	if err != nil && !errors.Is(err, ErrWrong) {
		err = &noAnswer{err}
	}
	return who, err
}

// askRadSec sends a request over TLS, which needs no repeating.
func askRadSec(ctx context.Context, at radiusAt, wire []byte, name string) (account, error) {
	conn, err := (&tls.Dialer{Config: at.tls}).DialContext(ctx, "tcp", at.address)
	if err != nil {
		return account{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write(wire); err != nil {
		return account{}, err
	}
	for {
		b := make([]byte, radius.MaxPacketLength)
		if _, err := io.ReadFull(conn, b[:4]); err != nil {
			if ctx.Err() != nil {
				err = errors.New("no answer")
			}
			return account{}, err
		}
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 20 || n > len(b) {
			return account{}, errors.New("the server does not speak RADIUS over TLS")
		}
		if _, err := io.ReadFull(conn, b[4:n]); err != nil {
			return account{}, err
		}
		r, err := answer(b[:n], wire, []byte(at.secret))
		if err != nil {
			return account{}, err
		}
		if who, err, ok := verdict(r, name); ok {
			return who, err
		}
	}
}

// TestRadius asks one server of c about a user. Without a name it asks about one that
// nobody has, because a refusal also proves the address and the secret.
func (a *Auth) TestRadius(ctx context.Context, c model.Config, s api.RadiusServer, name, password string) api.RadiusTest {
	made := name == ""
	if made {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		name, password = "test-"+hex.EncodeToString(b[:4]), hex.EncodeToString(b)
	}
	began := time.Now()
	who, err := a.askServer(ctx, c, s, name, password)
	out := api.RadiusTest{Milliseconds: model.Ptr(int(time.Since(began).Milliseconds()))}
	var silent *noAnswer
	switch {
	case errors.As(err, &silent):
		out.Milliseconds = nil
		// Servers say nothing to a client they do not know, or one with another secret.
		out.Message = "No valid answer: " + err.Error() + ". Check the address and the secret, and that this firewall is a client on the server"
	case err != nil && made:
		out.Answered, out.Message = true, "The server answers, and the secret is right. It refused a made-up user, as it should"
	case err != nil:
		out.Answered, out.Message = true, "The server answers, but refused this user"
	case made:
		out.Answered, out.Accepted, out.Message = true, true, "The server accepted a made-up user with a made-up password. Check its rules, or everybody can sign in"
	default:
		out.Answered, out.Accepted, out.Message = true, true, "The server accepted this user"
		if len(who.groups) > 0 {
			out.Groups = &who.groups
		}
	}
	return out
}
