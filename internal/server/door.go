package server

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Door is where the web interface and API listen. It is one listener for the
// HTTP server, whose port follows the configuration. Connections on the port of
// before go on, such as the one that carries the commit.
type Door struct {
	fixed string
	conns chan net.Conn
	done  chan struct{}
	wake  chan struct{}

	mu    sync.Mutex
	want  int
	now   net.Listener
	moved func()
}

// NewDoor listens on fixed, or on the port in the configuration without it.
func NewDoor(fixed string) *Door {
	return &Door{fixed: fixed, conns: make(chan net.Conn), done: make(chan struct{}), wake: make(chan struct{}, 1)}
}

// Moved sets what runs after the port changed.
func (d *Door) Moved(f func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.moved = f
}

// Prepare implements engine.Follower.
func (d *Door) Prepare(model.Config) error { return nil }

// Running implements engine.Follower.
func (d *Door) Running(c model.Config) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.want = model.WebPort(c)
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Open begins to listen.
func (d *Door) Open(port int) error {
	if err := d.listen(port); err != nil {
		return err
	}
	if d.fixed == "" {
		go d.follow(port)
	}
	return nil
}

func (d *Door) listen(port int) error {
	at := d.fixed
	if at == "" {
		at = fmt.Sprintf(":%d", port)
	}
	l, err := net.Listen("tcp", at)
	if err != nil {
		return err
	}
	d.mu.Lock()
	old := d.now
	d.now = l
	d.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go func() {
		for {
			c, err := l.Accept()
			if ne, ok := err.(net.Error); ok && ne.Timeout() { //nolint:errorlint // as net/http does
				continue
			} else if err != nil {
				d.mu.Lock()
				gone := d.now != l
				d.mu.Unlock()
				select {
				case <-d.done:
					return
				case <-time.After(100 * time.Millisecond): // such as too many open files
				}
				if gone {
					return
				}
				continue
			}
			select {
			case d.conns <- c:
			case <-d.done:
				_ = c.Close()
				return
			}
		}
	}()
	return nil
}

// follow moves to the port in the configuration. While that is in use, the web
// interface stays where it is, and this tries again.
func (d *Door) follow(port int) {
	said := 0
	for {
		select {
		case <-d.done:
			return
		case <-d.wake:
		case <-time.After(2 * time.Second):
		}
		d.mu.Lock()
		want, moved := d.want, d.moved
		d.mu.Unlock()
		if want == port || want == 0 {
			continue
		}
		if err := d.listen(want); err != nil {
			if said != want {
				slog.Error("the web interface cannot move to another port", "port", want, "error", err)
				said = want
			}
			continue
		}
		slog.Info("the web interface moved to another port", "port", want)
		port, said = want, 0
		if moved != nil {
			moved()
		}
	}
}

// Accept implements net.Listener.
func (d *Door) Accept() (net.Conn, error) {
	select {
	case c := <-d.conns:
		return c, nil
	case <-d.done:
		return nil, net.ErrClosed
	}
}

// Close implements net.Listener.
func (d *Door) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.done:
		return nil
	default:
	}
	close(d.done)
	if d.now == nil {
		return nil
	}
	return d.now.Close()
}

// Addr implements net.Listener.
func (d *Door) Addr() net.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.now.Addr()
}

// toWeb redirects from port 443 to the web interface. Programs with an API key get their
// answer from calls. They were set up when the API was on port 443, and most
// do not send the key again after a redirect to another port.
func toWeb(port func() int, calls http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" && strings.HasPrefix(r.URL.Path, "/api/") || agentPath(r.URL.Path) || oauthPath(r.URL.Path) {
			// Browsers send the session to every port of a host. It counts only on its own.
			r.Header.Del("Cookie")
			calls.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		// Something else can be published here tomorrow, so nobody may remember it.
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if m := r.Header.Get("Sec-Fetch-Mode"); r.URL.Path == "/" && m != "" && m != "navigate" {
			// A page that was open before the web interface moved looks here for a newer
			// program, see web/src/fresh.tsx. Browsers do not let it follow to another
			// port. This looks like one, so the page offers to load again.
			h.Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprint(w, `<!doctype html><title>Kuvryn Guard</title><script type="module" src="/moved.js"></script>`)
			return
		}
		m := hostRE.FindStringSubmatch(r.Host)
		if m == nil {
			http.Error(w, "Send the name or address of the firewall", http.StatusBadRequest)
			return
		}
		to := fmt.Sprintf("https://%s:%d", m[1], port())
		h.Set("Location", to+r.URL.RequestURI())
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusPermanentRedirect)
			_, _ = fmt.Fprintf(w, `{"message":"The API is at %s/api/v1. Change the address in this program"}`+"\n", to)
			return
		}
		w.WriteHeader(http.StatusPermanentRedirect)
	})
}
