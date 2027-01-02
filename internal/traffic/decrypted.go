package traffic

import (
	"net"
	"net/netip"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// undecidedFor is how long the events of a connection wait for the decrypting
// proxy, which first has to reach the server. Then they are written without the
// result. A result waits as long for the policy: the kernel collects reports
// for a moment before it sends them, so the proxy can be faster.
const undecidedFor = 30 * time.Second

// waiting has the events of a connection that is at the proxy.
type waiting struct{ events []api.Event }

// decide keeps the events of a connection until the proxy tells what it did.
func (l *Log) decide(c Conn, es ...api.Event) {
	w := &waiting{es}
	l.mu.Lock()
	r := l.early[c]
	delete(l.early, c)
	before := l.undecided[c] // of an older connection with the same ports
	l.undecided[c] = w
	l.mu.Unlock()
	if before != nil {
		l.write(before.events, nil, "")
	}
	if r != nil {
		l.Decrypted(*r)
		return
	}
	time.AfterFunc(undecidedFor, func() {
		l.mu.Lock()
		late := l.undecided[c] == w
		if late {
			delete(l.undecided, c)
		}
		l.mu.Unlock()
		if late {
			l.write(w.events, nil, "")
		}
	})
}

// joins lets an alert wait together with the other events of its connection.
func (l *Log) joins(c Conn, e api.Event) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range []Conn{c, c.back()} {
		if w := l.undecided[k]; w != nil {
			w.events = append(w.events, e)
			return true
		}
	}
	return false
}

// Decrypted takes what the proxy did with a connection.
func (l *Log) Decrypted(r decrypt.Report) {
	if r.Found != nil {
		l.malware(r)
		return
	}
	c := Conn{"tcp", r.Source, r.Dest, r.SourcePort, r.DestPort}
	via := throughInterface(r.Via)
	l.mu.Lock()
	w := l.undecided[c]
	if w == nil {
		l.early[c] = &r
		l.ownInside(c, r, owner{decrypted: &r, out: via, app: r.App})
		l.mu.Unlock()
		time.AfterFunc(undecidedFor, func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.early[c] == &r {
				delete(l.early, c)
			}
		})
		return
	}
	delete(l.undecided, c)
	o, ok := l.owners[c]
	if !ok {
		o = l.before[c]
	}
	o.decrypted, o.out = &r, via
	if r.Decision != nil {
		o.policy, o.action = r.Decision.Policy, string(r.Decision.Action)
	}
	if r.App != "" {
		o.app = r.App
	}
	l.owners[c] = o
	l.ownInside(c, r, o)
	l.mu.Unlock()
	l.write(w.events, &r, via)
}

// malware adds a file that the scanner found, or of a type that is not allowed.
func (l *Log) malware(r decrypt.Report) {
	f := *r.Found
	c := Conn{"tcp", r.Source, r.Dest, r.SourcePort, r.DestPort}
	action, severity := api.EventActionAlert, api.IpsSeverityMajor
	if f.Stopped {
		action = api.EventActionBlock
	}
	e := event(api.EventKindMalware, action, r.Time, c)
	if f.Type != "" {
		e = event(api.EventKindPolicy, api.EventActionBlock, r.Time, c)
	}
	add := func() {
		if f.Type != "" {
			e.Action = model.Ptr(api.EventActionBlock) // not that of the policy, which allows the connection
			e.FileType, e.Url, e.SizeBytes, e.ServerName = &f.Type, &f.URL, optional(f.Size), optional(f.Host)
			l.Add(e)
			return
		}
		e.Severity, e.Signature, e.Url, e.SizeBytes, e.ServerName = &severity, &f.Name, &f.URL, optional(f.Size), optional(f.Host)
		l.Add(e)
		if l.Malware != nil {
			l.Malware(e)
		}
	}
	// A small file can arrive before the kernel names the policy, on a busy machine
	// by more than a moment.
	var try func(left int)
	try = func(left int) {
		if l.explain(&e, c) || left == 0 {
			add()
			return
		}
		time.AfterFunc(ownerDelay, func() { try(left - 1) })
	}
	try(6)
}

// ownInside remembers a connection also the way that intrusion prevention sees
// it, where another port stands in for that of the server.
func (l *Log) ownInside(c Conn, r decrypt.Report, o owner) {
	if r.Inside != 0 {
		o.port, c.DstPort = c.DstPort, r.Inside
		l.owners[c] = o
	}
}

func (l *Log) write(es []api.Event, r *decrypt.Report, via string) {
	for _, e := range es {
		if e.Kind == api.EventKindPolicy && e.Policy == nil && (r == nil || r.Decision == nil || !r.Decision.Log) {
			continue // the policy does not log, or nobody knows it
		}
		if r != nil {
			e.Out = optional(via)
			decrypted(&e, r)
		}
		l.Add(e)
	}
}

func decrypted(e *api.Event, r *decrypt.Report) {
	if r == nil {
		return
	}
	if r.App != "" {
		e.App = &r.App
	}
	if d := r.Decision; d != nil {
		e.Policy = optional(d.Policy)
		if e.Kind == api.EventKindPolicy {
			a := api.EventAction(d.Action)
			e.Action = &a
		}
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
