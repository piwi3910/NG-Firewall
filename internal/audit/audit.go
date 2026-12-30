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

	"github.com/piwi3910/NG-Firewall/internal/api"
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

// Read returns up to limit entries, newest first, older than before and of
// one user. The zero time and an empty user mean any.
func (l *Log) Read(limit int, before time.Time, user string) []api.AuditEntry {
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
			if json.Unmarshal(sc.Bytes(), &e) != nil || (user != "" && e.User != user) || (!before.IsZero() && !e.Time.Before(before)) {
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
