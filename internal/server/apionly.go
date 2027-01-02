package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// A zone with access api and not https reaches the same port as the web interface, but
// only the API with API keys: no web interface, no passwords, no sessions and no setup.
// What decides is the interface where the connection came in, which the kernel knows
// and the other side cannot choose.

type arrivalKey struct{}

// arrival is the interface a connection came in on, or why that is not known.
type arrival struct {
	name string
	err  error
}

// withArrival is for http.Server.ConnContext.
func withArrival(ctx context.Context, c net.Conn) context.Context {
	var a arrival
	a.name, a.err = cameInOn(c)
	return context.WithValue(ctx, arrivalKey{}, a)
}

// cameInOn names the interface where the first packet of c came in. For one in a VRF
// that is the VRF.
func cameInOn(c net.Conn) (string, error) {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	t, ok := c.(*net.TCPConn)
	if !ok {
		return "", errors.New("not a TCP connection")
	}
	raw, err := t.SyscallConn()
	if err != nil {
		return "", err
	}
	// The kernel keeps the interface for the options that a program asks for.
	level, want, get := unix.IPPROTO_IPV6, unix.IPV6_2292PKTINFO, unix.IPV6_2292PKTOPTIONS
	if a, ok := t.RemoteAddr().(*net.TCPAddr); ok && a.IP.To4() != nil {
		level, want, get = unix.IPPROTO_IP, unix.IP_PKTINFO, unix.IP_PKTOPTIONS
	}
	index := 0
	var failed error
	err = raw.Control(func(fd uintptr) {
		if failed = unix.SetsockoptInt(int(fd), level, want, 1); failed != nil {
			return
		}
		buf := make([]byte, 256)
		size := uint32(len(buf))
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, uintptr(level), uintptr(get), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
		_ = unix.SetsockoptInt(int(fd), level, want, 0)
		if e != 0 {
			failed = e
			return
		}
		index, failed = packetInterface(buf[:size])
	})
	if err = errors.Join(err, failed); err != nil {
		return "", err
	}
	i, err := net.InterfaceByIndex(index)
	if err != nil {
		return "", err
	}
	return i.Name, nil
}

// packetInterface reads the number of the interface from what the kernel answers.
func packetInterface(b []byte) (int, error) {
	ms, err := unix.ParseSocketControlMessage(b)
	if err != nil {
		return 0, err
	}
	for _, m := range ms {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= 4:
			return int(binary.NativeEndian.Uint32(m.Data)), nil
		case m.Header.Level == unix.IPPROTO_IPV6 && (m.Header.Type == unix.IPV6_PKTINFO || m.Header.Type == unix.IPV6_2292PKTINFO) && len(m.Data) >= 20:
			return int(binary.NativeEndian.Uint32(m.Data[16:])), nil
		}
	}
	return 0, errors.New("the kernel does not say where the connection came in")
}

// apiOnly remembers for a second which interfaces only get the API.
type apiOnly struct {
	mu     sync.Mutex
	at     time.Time
	names  map[string]bool
	failed sync.Once
}

func (s *Server) onlyAPI(r *http.Request) bool {
	o := &s.apiOnly
	o.mu.Lock()
	if now := time.Now(); now.Sub(o.at) > time.Second || now.Before(o.at) {
		o.names = nil
		if len(model.ApiZones(s.engine.View())) > 0 {
			o.names = model.ApiInterfaces(s.engine.Effective())
		}
		o.at = now
	}
	names := o.names
	o.mu.Unlock()
	if len(names) == 0 {
		return false
	}
	a, ok := r.Context().Value(arrivalKey{}).(arrival)
	if !ok || a.err != nil {
		// Rather too little than the web interface for a zone without it.
		o.failed.Do(func() {
			slog.Error("a connection gets only the API, because its interface is not known", "error", a.err)
		})
		return true
	}
	return names[a.name]
}

// onlyKeys answers requests with an API key, and what programs need to get one.
func (s *Server) onlyKeys(calls http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", s.identify(false, calls))
	s.agents(mux, calls)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, fail(http.StatusNotFound, "Only the API is here, with an API key"))
	})
	return headers(http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Cookie")
		if r.URL.Path == consentPath {
			writeError(w, fail(http.StatusForbidden, "To let an AI agent in, open this page from a network that may use the web interface"))
			return
		}
		if agentPath(r.URL.Path) || oauthPath(r.URL.Path) {
			mux.ServeHTTP(w, r)
			return
		}
		if c, ok := s.auth.Lookup(tokenOf(r)); !ok || c.Token == "" {
			writeError(w, fail(http.StatusUnauthorized, "Send an API key as Authorization: Bearer"))
			return
		}
		mux.ServeHTTP(w, r)
	})))
}
