// Package decoy takes connections to addresses that nobody uses. Whoever
// connects there looks for something to attack.
package decoy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	maxConnections = 200
	patience       = 10 * time.Second
	retry          = 30 * time.Second
)

// What a computer says first on these ports.
var greetings = map[uint16]string{
	21: "220 (vsFTPd 3.0.5)\r\n",
	22: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n",
	23: "login: ",
}

var services = map[uint16]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 80: "web", 443: "web", 445: "Windows file sharing", 1433: "SQL Server", 3306: "MySQL", 3389: "remote desktop", 5900: "VNC", 8080: "web",
}

// Manager serves the decoys while there are any.
type Manager struct {
	caught func(from netip.Addr, text string)
	// where returns the address that a client wanted to reach.
	where func(*net.TCPConn) (netip.AddrPort, error)
	port  int

	mu   sync.Mutex
	on   bool
	wake chan struct{}
}

// New makes a manager that tells caught about every connection.
func New(caught func(from netip.Addr, text string)) *Manager {
	return &Manager{caught: caught, where: decrypt.OriginalDest, port: model.DecoyPort, wake: make(chan struct{}, 1)}
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.on = len(model.Decoys(c)) > 0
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
				go m.serve(l)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-again:
		}
	}
}

func (m *Manager) serve(l net.Listener) {
	free := make(chan struct{}, maxConnections)
	for {
		free <- struct{}{}
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			m.answer(c)
			<-free
		}()
	}
}

// answer greets the client, reads a little and ends the connection. What the
// client sends goes nowhere.
func (m *Manager) answer(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	from, ok := c.RemoteAddr().(*net.TCPAddr)
	t, plain := c.(*net.TCPConn)
	if !ok || !plain {
		return
	}
	to, err := m.where(t)
	if err != nil {
		return
	}
	service := services[to.Port()]
	if service == "" {
		service = "TCP"
	}
	// The connection is open, so the address of the sender is not made up.
	m.caught(from.AddrPort().Addr().Unmap(), fmt.Sprintf("Connected to the decoy %s, port %d (%s)", to.Addr().Unmap(), to.Port(), service))
	_, _ = io.WriteString(c, greetings[to.Port()])
	_, _ = io.CopyN(io.Discard, c, 512)
}
