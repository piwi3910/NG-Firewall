package traffic

import (
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// hostDelay is how long an entry waits for the name of its server, which
	// comes from another program.
	hostDelay = 700 * time.Millisecond
	keepHosts = 50_000
	// A connection that is refused is tried again and again for a while.
	sameTry    = 2 * time.Minute
	maxRefused = 20_000
	keepAll    = 10_000
)

// FollowAll starts or stops keeping every connection. They are only in memory.
func (l *Log) FollowAll(on bool) {
	if !on {
		l.All.Store(nil)
	} else if l.All.Load() == nil {
		l.All.Store(&Log{most: keepAll})
	}
}

// Named remembers the server that a client asked for.
func (l *Log) Named(c Conn, host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hosts) >= keepHosts/2 {
		l.hostsBefore, l.hosts = l.hosts, map[Conn]string{}
	}
	l.hosts[c] = host
}

func (l *Log) host(c Conn) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if h, ok := l.hosts[c]; ok {
		return h
	}
	return l.hostsBefore[c]
}

// again reports whether this is one more try of a connection that was refused.
func (l *Log) again(c Conn, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	last, ok := l.refused[c]
	if len(l.refused) >= maxRefused {
		clear(l.refused)
	}
	l.refused[c] = now
	return ok && now.Sub(last) < sameTry
}

// follow puts a decision of a policy in the list of all connections.
func (l *Log) follow(e api.Event, c Conn) {
	all := l.All.Load()
	if all == nil {
		return
	}
	refused := *e.Action == api.EventActionDeny || *e.Action == api.EventActionReject
	if !refused && *e.Action != api.EventActionAllow || refused && l.again(c, e.Time) {
		return
	}
	e.Kind = api.EventKindConnection
	time.AfterFunc(hostDelay, func() {
		a := l.About(c)
		e.ServerName = optional(a.Host)
		if a.App != "" {
			e.App = &a.App
		}
		if o, ok := l.owner(c); ok && o.decrypted != nil {
			decrypted(&e, o.decrypted)
			e.Policy, e.Out = optional(o.policy), optional(o.out)
			if o.action != "" {
				action := api.EventAction(o.action)
				e.Action = &action
			}
		}
		if l.Describe != nil {
			l.Describe(&e)
		}
		all.Add(e)
		if blocked(e) && l.Refused != nil {
			l.Refused(e)
		}
	})
}
