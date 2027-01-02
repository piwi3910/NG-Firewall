// Package decoy takes connections to addresses that nobody uses. Whoever
// connects there looks for something to attack.
package decoy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	maxConnections = 200
	patience       = 10 * time.Second
	retry          = 30 * time.Second
)

// Manager serves the decoys while there are any.
type Manager struct {
	caught func(from netip.Addr, text string)
	// where returns the address that a client wanted to reach.
	where func(*net.TCPConn) (netip.AddrPort, error)
	port  int

	// Find says where a sender is.
	Find func(ctx context.Context, a netip.Addr) Place
	// Neighbours has the hardware addresses behind the addresses on connected networks.
	Neighbours func(ctx context.Context) (map[netip.Addr]string, error)
	// Contents resolves the exceptions.
	Contents func(model.Config) objects.Contents
	// Note writes to the log what a sender did.
	Note func(name, text string)
	// Fresh runs when the senders changed.
	Fresh func()

	mu      sync.Mutex
	c       model.Config
	on      bool
	answers bool
	hits    State
	dirty   bool
	file    string
	wake    chan struct{}
}

// New makes a manager that tells caught about every connection.
func New(caught func(from netip.Addr, text string)) *Manager {
	return &Manager{caught: caught, where: decrypt.OriginalDest, port: model.DecoyPort, wake: make(chan struct{}, 1), hits: State{},
		Find:       func(context.Context, netip.Addr) Place { return Place{} },
		Neighbours: func(context.Context) (map[netip.Addr]string, error) { return nil, nil },
		Contents:   func(model.Config) objects.Contents { return nil },
		Note:       func(string, string) {}, Fresh: func() {},
	}
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.c, m.on = c, len(model.Decoys(c)) > 0
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run listens while there are decoys, until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	var l net.Listener
	stop := func() {
		if l != nil {
			_ = l.Close()
			l = nil
		}
	}
	defer stop()
	defer m.Save()
	save := time.NewTicker(saveEach)
	defer save.Stop()
	for {
		m.mu.Lock()
		on := m.on
		m.mu.Unlock()
		var again <-chan time.Time
		if !on {
			stop()
		} else if l == nil {
			// Decoys are IPv4 only.
			x, err := net.Listen("tcp4", ":"+strconv.Itoa(m.port))
			if err != nil {
				slog.Error("the decoys do not answer", "error", err)
				again = time.After(retry)
			} else {
				l = x
				go m.serve(ctx, l)
			}
		}
		m.mu.Lock()
		m.answers = l != nil
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-again:
		case <-save.C:
			m.Save()
		}
	}
}

func (m *Manager) serve(ctx context.Context, l net.Listener) {
	free := make(chan struct{}, maxConnections)
	for {
		free <- struct{}{}
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() {
				// What strangers send must never stop the firewall.
				if x := recover(); x != nil {
					slog.Error("a connection to a decoy ended badly", "error", x)
				}
				_ = c.Close()
				<-free
			}()
			m.answer(ctx, c)
		}()
	}
}

// exempt reports whether connections of a do not count.
func (m *Manager) exempt(a netip.Addr) bool {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	if c.Decoy == nil || len(model.List(c.Decoy.Exceptions)) == 0 {
		return false
	}
	all := m.Contents(c)
	return slices.ContainsFunc(model.List(c.Decoy.Exceptions), func(n string) bool { return ipset.Contains(all[n], a) })
}

// answer writes down who connects, plays the service for a while and ends the
// connection. What the client sends goes nowhere.
func (m *Manager) answer(ctx context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(patience))
	remote, ok := c.RemoteAddr().(*net.TCPAddr)
	t, plain := c.(*net.TCPConn)
	if !ok || !plain {
		return
	}
	to, err := m.where(t)
	if err != nil {
		return
	}
	from, decoy, port := remote.AddrPort().Addr().Unmap(), to.Addr().Unmap(), int(to.Port())
	if m.exempt(from) {
		_ = talk(c, port)
		return
	}
	// The connection is open, so the address of the sender is not made up.
	where := fmt.Sprintf("the decoy %s, port %d (%s)", decoy, port, model.DecoyTitle(port))
	m.caught(from, "Connected to "+where)
	now := time.Now().UTC()
	p := m.Find(ctx, from)
	id, known := m.connected(Hit{From: from, MAC: p.MAC, Interface: p.Interface, Decoy: decoy, Port: port, First: now, Last: now})
	what := talk(c, port)
	if news := m.tried(id, what); known && !news {
		return
	}
	text := from.String() + " connected to " + where
	if len(what) > 0 {
		text += ": " + strings.Join(what, ", ")
	}
	m.Note(from.String(), text)
}
