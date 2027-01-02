// Package audit keeps the record of who did what on the firewall.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

const (
	maxSize = 8 << 20 // of one file
	keep    = 4       // files
)

// Log appends to a file with one entry per line.
type Log struct {
	path string
	mu   sync.Mutex

	// OnAdd gets every new entry. It must return quickly.
	OnAdd func(api.AuditEntry)
}

// New returns the record kept at path.
func New(path string) *Log { return &Log{path: path} }

// Path is where the newest entries are.
func (l *Log) Path() string { return l.path }

func (l *Log) file(n int) string {
	if n == 0 {
		return l.path
	}
	return fmt.Sprintf("%s.%d", l.path, n)
}

// Add writes an entry, with the current time if it has none. The journal of
// the system gets it too.
func (l *Log) Add(e api.AuditEntry) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	args := []any{"user", e.User, "action", e.Action, "ok", e.Ok}
	for k, v := range map[string]*string{"address": e.Address, "token": e.Token, "detail": e.Detail} {
		if v != nil {
			args = append(args, k, *v)
		}
	}
	slog.Info("audit", args...)
	if l.OnAdd != nil {
		l.OnAdd(e)
	}
	b, err := json.Marshal(e)
	if err != nil {
		slog.Error("cannot write the audit record", "error", err)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, err := os.Stat(l.path); err == nil && st.Size() > maxSize {
		for n := keep - 1; n > 0; n-- {
			_ = os.Rename(l.file(n-1), l.file(n))
		}
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, werr := f.Write(append(b, '\n'))
		err = errors.Join(werr, f.Close())
	}
	if err != nil {
		slog.Error("cannot write the audit record", "error", err)
	}
}

// Query picks entries. Zero values match everything.
type Query struct {
	Limit         int
	Before, Since time.Time
	User          string
	Search        string // in the language of the package search
}

var fields = map[string]func(e api.AuditEntry) string{
	"user": func(e api.AuditEntry) string { return e.User },
	"from": func(e api.AuditEntry) string {
		if e.Address == nil {
			return "console"
		}
		return *e.Address
	},
	"action": func(e api.AuditEntry) string { return e.Action },
	"detail": func(e api.AuditEntry) string { return str(e.Detail) },
	"token":  func(e api.AuditEntry) string { return str(e.Token) },
	"result": func(e api.AuditEntry) string {
		if e.Ok {
			return "done"
		}
		return "refused"
	},
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func matches(e api.AuditEntry) func(search.Term) bool {
	return func(t search.Term) bool {
		if t.Field != "" {
			return t.Is(fields[t.Field](e))
		}
		for _, f := range fields {
			if t.In(f(e)) {
				return true
			}
		}
		return false
	}
}

// Read returns entries, the newest first.
func (l *Log) Read(q Query) []api.AuditEntry {
	words := search.Parse(q.Search, func(f string) bool { return fields[f] != nil })
	limit := q.Limit
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []api.AuditEntry{}
	for n := 0; n < keep && len(out) < limit; n++ {
		f, err := os.Open(l.file(n))
		if err != nil {
			continue
		}
		var part []api.AuditEntry
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var e api.AuditEntry
			if json.Unmarshal(sc.Bytes(), &e) != nil || (q.User != "" && e.User != q.User) || (!q.Before.IsZero() && !e.Time.Before(q.Before)) || e.Time.Before(q.Since) || !words.Match(matches(e)) {
				continue
			}
			if part = append(part, e); len(part) > 2*limit {
				part = slices.Clone(part[len(part)-limit:])
			}
		}
		_ = f.Close()
		slices.Reverse(part)
		out = append(out, part[:min(len(part), limit-len(out))]...)
	}
	return out
}
