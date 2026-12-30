package traffic

import (
	"net"
	"net/netip"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/decrypt"
)

// undecidedFor is how long an event waits for the decrypting proxy, which
// first has to reach the server. Then it is written without the result.
const undecidedFor = 30 * time.Second

// decide keeps the event of a connection until the proxy tells what it did.
func (l *Log) decide(c Conn, e api.Event) {
	l.mu.Lock()
	for _, m := range []map[Conn]owner{l.owners, l.before} {
		if o := m[c]; o.decrypted != nil {
			l.mu.Unlock()
			decrypted(&e, o.decrypted)
			l.Add(e)
			return
		}
	}
	l.undecided[c] = &e
	l.mu.Unlock()
	time.AfterFunc(undecidedFor, func() {
		l.mu.Lock()
		late := l.undecided[c] == &e
		if late {
			delete(l.undecided, c)
		}
		l.mu.Unlock()
		if late {
			l.Add(e)
		}
	})
}

// Decrypted takes what the proxy did with a connection.
func (l *Log) Decrypted(r decrypt.Report) {
	c := Conn{"tcp", r.Source, r.Dest, r.SourcePort, r.DestPort}
	if !l.settle(c, r) {
		// The kernel collects reports for a moment before it sends them, so
		// this can come before the policy of the connection.
		time.AfterFunc(ownerDelay, func() { l.settle(c, r) })
	}
}

func (l *Log) settle(c Conn, r decrypt.Report) bool {
	via := throughInterface(r.Via)
	l.mu.Lock()
	o, ok := l.owners[c]
	if !ok {
		o, ok = l.before[c]
	}
	if !ok {
		l.mu.Unlock()
		return false
	}
	o.decrypted, o.out = &r, via
	l.owners[c] = o
	e := l.undecided[c]
	delete(l.undecided, c)
	l.mu.Unlock()
	if e != nil {
		e.Out = optional(via)
		decrypted(e, &r)
		l.Add(*e)
	}
	return true
}

func decrypted(e *api.Event, r *decrypt.Report) {
	if r == nil {
		return
	}
	e.ServerName, e.Decryption, e.DecryptionReason = optional(r.Host), optional(r.Result), optional(r.Reason)
	if e.Kind == api.EventKindPolicy && r.Result == api.DecryptionResultStopped {
		deny := api.EventActionDeny
		e.Action = &deny
	}
}

// throughInterface finds the interface with an address of this machine.
func throughInterface(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		as, _ := i.Addrs()
		for _, x := range as {
			if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
				return i.Name
			}
		}
	}
	return ""
}
