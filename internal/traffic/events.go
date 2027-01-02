// Package traffic is the log of what the firewall decided: matches of policies
// and alerts of intrusion prevention, in one list.
package traffic

import (
	"bufio"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/classify"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

const (
	keepInMemory = 20_000
	// The file is replaced when it has this size, and the one before is kept,
	// so a flood of events cannot fill the disk.
	maxFile = 32 << 20
	// keepOwners is how many connections are remembered with their policy.
	keepOwners = 200_000
	fileName   = "events.jsonl"
)

// Conn identifies a connection by its first packet, as the policies see it.
type Conn struct {
	Protocol         string
	Source, Dest     string
	SrcPort, DstPort int
}

// back is how the packets of an answer look.
func (c Conn) back() Conn { return Conn{c.Protocol, c.Dest, c.Source, c.DstPort, c.SrcPort} }

type owner struct {
	policy, in, out, app, action string
	decrypted                    *decrypt.Report
	port                         int // of the server, when intrusion prevention sees another
}

// Log keeps the latest events in memory and on disk.
type Log struct {
	path string
	most int // entries in memory, or a usual number
	// byTime makes numbers of the time. An entry that is read again after a
	// restart then has the same one, so an open page goes on where it was.
	byTime bool

	mu     sync.Mutex
	list   []api.Event
	last   int64
	file   *os.File
	out    *bufio.Writer
	size   int64
	owners map[Conn]owner
	// before has the older half of the connections. Swapping the two forgets
	// the oldest without looking at each.
	before map[Conn]owner
	// undecided has the events of connections that are at the decrypting proxy.
	undecided map[Conn]*waiting
	// early has what the proxy said about connections not seen yet.
	early map[Conn]*decrypt.Report
	// hosts has the servers that clients asked for, in two halves like owners.
	hosts, hostsBefore map[Conn]string
	// refused has when a connection was last refused, because its owner tries again.
	refused map[Conn]time.Time

	// OnAdd gets every new event. It must return quickly.
	OnAdd func(api.Event)
	// App gives the name for the number of an app on a packet.
	App func(number uint32) string
	// Arrived gives the interface that a device is on, when in is one of the
	// proxy that made the connection for it.
	Arrived func(in, source string) string
	// Keyword gives the word that a policy puts in its log entries, or what is
	// blocked between two interfaces when no policy decided.
	Keyword func(policy, in, out string) string
	// Website gives the web filter of a policy and why it blocks a host.
	Website func(policy, host string) (filter, reason string)
	// Threat hears about traffic that threat blocking stopped.
	Threat func(api.Event)
	// Malware hears about each file with malware.
	Malware func(api.Event)
	// Describe adds who and where the addresses of an event are.
	Describe func(*api.Event)
	// All gets every connection, also those that no policy logs. Nil turns it off.
	All atomic.Pointer[Log]
	// Services has what the services say about their work, next to what happened
	// on the firewall. It is apart because there is a lot of it, and only in memory.
	Services *Log
	// Refused hears about each new connection that was not allowed.
	Refused func(api.Event)
}

// app reads the app from the mark of a packet. Zero means not known.
func (l *Log) app(mark uint32) string {
	if n := mark & classify.AppMask; n != 0 && l.App != nil {
		return l.App(n)
	}
	return ""
}

// Open reads the latest events from dir and continues there. The log also works
// after an error, but only in memory.
func Open(dir string) (*Log, error) {
	l := &Log{Services: &Log{most: keepServices, byTime: true}, path: filepath.Join(dir, fileName), owners: map[Conn]owner{}, undecided: map[Conn]*waiting{}, early: map[Conn]*decrypt.Report{}, hosts: map[Conn]string{}, refused: map[Conn]time.Time{}}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return l, err
	}
	for _, p := range []string{l.path + ".1", l.path} {
		l.read(p)
	}
	return l, l.open()
}

func (l *Log) read(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e api.Event
		// A power cut can leave half a line.
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Id > l.last {
			l.keep(e)
		}
	}
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	l.file, l.out, l.size = f, bufio.NewWriterSize(f, 1<<16), st.Size()
	return nil
}

func (l *Log) keep(e api.Event) {
	l.last = e.Id
	l.list = append(l.list, e)
	most := l.most
	if most == 0 {
		most = keepInMemory
	}
	if len(l.list) >= 2*most {
		l.list = slices.Clone(l.list[len(l.list)-most:])
	}
}

// word fills in the keyword of the policy that decided.
func (l *Log) word(e *api.Event) {
	if e.Kind == api.EventKindPolicy && l.Keyword != nil {
		e.Keyword = optional(l.Keyword(model.Str(e.Policy), model.Str(e.In), model.Str(e.Out)))
	}
}

func (l *Log) next(e api.Event) int64 {
	if l.byTime {
		return max(l.last+1, e.Time.UnixMicro())
	}
	return l.last + 1
}

// Fill puts entries from before in the log of services, in order of time. They
// take the place of all that was added until now, except what keep says.
func (l *Log) Fill(before []api.Event, keep func(api.Event) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.list {
		if keep(e) {
			before = append(before, e)
		}
	}
	slices.SortStableFunc(before, func(a, b api.Event) int { return a.Time.Compare(b.Time) })
	l.list, l.last = nil, 0
	for _, e := range before {
		e.Id = l.next(e)
		l.keep(e)
	}
}

// Add writes an event. Its number is set here.
func (l *Log) Add(e api.Event) {
	l.word(&e)
	if l.Describe != nil {
		l.Describe(&e)
	}
	if l.OnAdd != nil {
		l.OnAdd(e)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Id = l.next(e)
	l.keep(e)
	b, err := json.Marshal(e)
	if err != nil || l.out == nil {
		return
	}
	n, _ := l.out.Write(append(b, '\n'))
	if l.size += int64(n); l.size < maxFile {
		return
	}
	_ = l.out.Flush()
	_ = l.file.Close()
	l.out = nil
	if err := os.Rename(l.path, l.path+".1"); err != nil {
		slog.Error("cannot start a new event log", "error", err)
	}
	if err := l.open(); err != nil {
		slog.Error("events are no longer written to disk", "error", err)
	}
}

// Flush writes what is still in memory to the file.
func (l *Log) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.out != nil {
		_ = l.out.Flush()
	}
}

// Own remembers which policy allowed a connection.
func (l *Log) Own(c Conn, policy, action, in, out, app string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.owners) >= keepOwners/2 {
		l.before, l.owners = l.owners, map[Conn]owner{}
	}
	l.owners[c] = owner{policy: policy, in: in, out: out, app: app, action: action}
}

// Owner tells which policy decided about a connection, its interfaces and its app.
func (l *Log) Owner(c Conn) (policy, in, out, app string) {
	o, _ := l.owner(c)
	return o.policy, o.in, o.out, o.app
}

// Ownership is all that is known about a connection.
type Ownership struct{ Policy, In, Out, App, Host, Action, Decryption, Reason string }

// About tells what is known about a connection.
func (l *Log) About(c Conn) Ownership {
	o, _ := l.owner(c)
	a := Ownership{Policy: o.policy, In: o.in, Out: o.out, App: o.app, Host: l.host(c), Action: o.action}
	if r := o.decrypted; r != nil {
		a.Decryption, a.Reason = string(r.Result), r.Reason
		if r.Host != "" {
			a.Host = r.Host
		}
		if r.Decision != nil {
			a.Action = string(r.Decision.Action)
		}
		if r.Result == api.DecryptionResultStopped {
			a.Action = string(api.EventActionDeny)
		}
	}
	return a
}

func (l *Log) owner(c Conn) (owner, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range []map[Conn]owner{l.owners, l.before} {
		for _, k := range []Conn{c, c.back()} {
			if o, ok := m[k]; ok {
				return o, true
			}
		}
	}
	return owner{}, false
}

func has(e api.Event, t search.Term) bool {
	for _, v := range []string{model.Str(e.Policy), model.Str(e.Source), model.Str(e.Destination), model.Str(e.Signature), model.Str(e.SignatureId),
		model.Str(e.Category), model.Str(e.Protocol), model.Str(e.Application), model.Str(e.App), model.Str(e.In), model.Str(e.Out), action(e), model.Str(e.Event), model.Str(e.Name), model.Str(e.Text),
		model.Str(e.ServerName), model.Str(e.Url), model.Str(e.Service), model.Str(e.Request), model.Str(e.Reference), result(e), model.Str(e.List), model.Str(e.Keyword), model.Str(e.Site), model.Str(e.Device), model.Str(e.DeviceName), model.Str(e.User), number(e.DestinationPort), number(e.SourcePort)} {
		if t.In(v) {
			return true
		}
	}
	return false
}

func action(e api.Event) string {
	if e.Action == nil {
		return ""
	}
	return string(*e.Action)
}

func result(e api.Event) string {
	if e.Decryption == nil {
		return ""
	}
	return string(*e.Decryption)
}

// System adds something that happened on the firewall itself.
func (l *Log) System(e events.Event) {
	x := api.Event{Time: e.Time, Kind: api.EventKindSystem, Event: optional(e.Kind), Name: optional(e.Name), Text: optional(e.Text)}
	x.Part = optional(partOf(x))
	l.Add(x)
	if l.Services != nil {
		l.Services.Add(x)
	}
	l.Flush()
}

func optional[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

func event(kind api.EventKind, action api.EventAction, t time.Time, c Conn) api.Event {
	return api.Event{
		Time: t, Kind: kind, Action: &action,
		Protocol: optional(c.Protocol), Source: optional(c.Source), Destination: optional(c.Dest),
		SourcePort: optional(c.SrcPort), DestinationPort: optional(c.DstPort),
	}
}
