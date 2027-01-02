package offsite

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	atOnce   = 4                // connections to one place
	oneFile  = 5 * time.Minute  // for one operation
	lifetime = 10 * time.Minute // of a connection
	// A server may end a connection that nobody uses.
	unused = 20 * time.Second
	// known is how long we trust what we saw in a folder. We are the only one who writes there.
	known = time.Minute
)

// Files are all files of a place, with folders in their names. Several can be read and
// written at a time.
type Files struct {
	open func(context.Context) (place, error)
	free chan struct{}

	making sync.Mutex

	mu      sync.Mutex
	idle    []*connection
	made    map[string]bool
	folders map[string]*listing
	changes int // of files, by us
	closed  bool
}

type connection struct {
	place
	end  context.CancelFunc
	till time.Time
	used time.Time
}

type listing struct {
	at    time.Time
	files map[string]Entry
}

// Reach gives access to the files of p. The connections are made when they are needed.
func (m *Manager) Reach(p api.BackupPlace) *Files {
	most := atOnce
	if p.Type == api.BackupPlaceTypeNfs {
		most = 1 // the library has one connection for each share
	}
	id := p.Name
	if p.Uuid != nil {
		id = string(*p.Uuid)
	}
	p.Name = "files " + id
	return newFiles(most, func(ctx context.Context) (place, error) {
		m.mu.Lock()
		key, err := m.identity()
		r := record{}
		if old := m.state.Servers[id]; old != nil {
			r = *old
		}
		m.mu.Unlock()
		if err != nil {
			return nil, err
		}
		before := r
		to, err := m.open(ctx, p, &r, key)
		if err == nil && (r.HostKey != before.HostKey || r.Server != before.Server) {
			m.mu.Lock()
			if m.state.Servers == nil {
				m.state.Servers = map[string]*record{}
			}
			m.state.Servers[id] = &record{HostKey: r.HostKey, Server: r.Server}
			m.save()
			m.mu.Unlock()
		}
		return to, err
	})
}

// Meet says which server p has, and lets it show another key once when forget is set.
func (m *Manager) Meet(p api.BackupPlace, forget bool) (key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := p.Name
	if p.Uuid != nil {
		id = string(*p.Uuid)
	}
	r := m.state.Servers[id]
	if r == nil {
		return ""
	}
	if forget {
		delete(m.state.Servers, id)
		m.save()
	}
	return r.HostKey
}

func newFiles(most int, open func(context.Context) (place, error)) *Files {
	return &Files{open: open, free: make(chan struct{}, most), made: map[string]bool{}, folders: map[string]*listing{}}
}

// with calls f with a connection. One that was open before can have ended, so then
// another one tries again.
func (t *Files) with(ctx context.Context, f func(context.Context, place) error) error {
	ctx, cancel := context.WithTimeout(ctx, oneFile)
	defer cancel()
	select {
	case t.free <- struct{}{}:
		defer func() { <-t.free }()
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		c, old, err := t.take(ctx)
		if err != nil {
			return err
		}
		stop := context.AfterFunc(ctx, c.end)
		err = f(ctx, c.place)
		ended := !stop()
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			t.giveBack(c, ended)
			return err
		}
		c.close()
		c.end()
		if ctx.Err() != nil {
			return errors.New("the place for backups takes too long to answer")
		}
		if !old {
			return err
		}
	}
}

func (t *Files) take(ctx context.Context) (c *connection, old bool, err error) {
	now := time.Now()
	t.mu.Lock()
	for len(t.idle) > 0 && c == nil {
		last := len(t.idle) - 1
		c, t.idle = t.idle[last], t.idle[:last]
		if now.After(c.till) || now.Sub(c.used) > unused {
			go c.stop()
			c = nil
		}
	}
	t.mu.Unlock()
	if c != nil {
		return c, true, nil
	}
	life, end := context.WithTimeout(context.Background(), lifetime)
	stop := context.AfterFunc(ctx, end)
	to, err := t.open(life)
	if !stop() && err == nil {
		to.close()
		err = ctx.Err()
	}
	if err != nil {
		end()
		return nil, false, err
	}
	return &connection{place: to, end: end, till: now.Add(lifetime - oneFile)}, false, nil
}

func (c *connection) stop() {
	c.close()
	c.end()
}

func (t *Files) giveBack(c *connection, ended bool) {
	c.used = time.Now()
	t.mu.Lock()
	keep := !ended && !t.closed
	if keep {
		t.idle = append(t.idle, c)
	}
	t.mu.Unlock()
	if !keep {
		c.stop()
	}
}

// Rest ends the connections that nobody uses.
func (t *Files) Rest() {
	t.mu.Lock()
	var old []*connection
	t.idle = slices.DeleteFunc(t.idle, func(c *connection) bool {
		if time.Since(c.used) < unused {
			return false
		}
		old = append(old, c)
		return true
	})
	t.mu.Unlock()
	for _, c := range old {
		c.stop()
	}
}

// Close ends all connections.
func (t *Files) Close() {
	t.mu.Lock()
	t.closed = true
	old := t.idle
	t.idle = nil
	t.mu.Unlock()
	for _, c := range old {
		c.stop()
	}
}

func split(name string) (folder, base string) {
	folder, base = path.Split(name)
	return strings.TrimSuffix(folder, "/"), base
}

// make makes a folder that is not known. Two at a time would make two on Google Drive, and
// other servers refuse one of them.
func (t *Files) make(ctx context.Context, p place, folder string) error {
	t.making.Lock()
	defer t.making.Unlock()
	t.mu.Lock()
	there := folder == "" || t.made[folder]
	t.mu.Unlock()
	if there {
		return nil
	}
	if err := p.makeFolder(ctx, folder); err != nil {
		return err
	}
	t.mu.Lock()
	t.made[folder] = true
	t.mu.Unlock()
	return nil
}

// Put writes a file, and the folders it is in.
func (t *Files) Put(ctx context.Context, name string, data []byte) error {
	folder, base := split(name)
	err := t.with(ctx, func(ctx context.Context, p place) error {
		if err := t.make(ctx, p, folder); err != nil {
			return fmt.Errorf("making the folder %s: %w", folder, err)
		}
		return p.put(ctx, name, data)
	})
	t.mu.Lock()
	defer t.mu.Unlock()
	t.changes++
	if err != nil {
		// Somebody can have deleted the folder, and it is not known what was written.
		delete(t.made, folder)
		delete(t.folders, folder)
		return err
	}
	if l := t.folders[folder]; l != nil {
		l.files[base] = Entry{Name: base, Size: int64(len(data)), Time: time.Now()}
	}
	return nil
}

// Get reads a part of a file. A size below 0 is the rest of it. It returns fs.ErrNotExist
// when there is none.
func (t *Files) Get(ctx context.Context, name string, from, size int64) (b []byte, err error) {
	err = t.with(ctx, func(ctx context.Context, p place) error {
		var err error
		b, err = p.get(ctx, name, from, size)
		return err
	})
	return b, err
}

// List returns what is in a folder, by name. One that does not exist is empty.
func (t *Files) List(ctx context.Context, folder string) ([]Entry, error) {
	t.mu.Lock()
	if l := t.folders[folder]; l != nil && time.Since(l.at) < known {
		defer t.mu.Unlock()
		return sorted(l), nil
	}
	now, before := &listing{time.Now(), map[string]Entry{}}, t.changes
	t.mu.Unlock()
	var got []Entry
	err := t.with(ctx, func(ctx context.Context, p place) error {
		var err error
		got, err = p.entries(ctx, folder)
		return err
	})
	if err != nil {
		return nil, err
	}
	for _, e := range got {
		// Halves of files, which an interruption left.
		if !strings.HasSuffix(e.Name, ".part") {
			now.files[e.Name] = e
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// It may miss what was written meanwhile.
	if t.changes == before {
		t.folders[folder] = now
	} else {
		delete(t.folders, folder)
	}
	return sorted(now), nil
}

func sorted(l *listing) []Entry {
	return slices.SortedFunc(maps.Values(l.files), func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
}

// Stat looks for a file, and returns fs.ErrNotExist when there is none.
func (t *Files) Stat(ctx context.Context, name string) (Entry, error) {
	folder, base := split(name)
	l, err := t.List(ctx, folder)
	if err != nil {
		return Entry{}, err
	}
	if i := slices.IndexFunc(l, func(e Entry) bool { return e.Name == base }); i >= 0 {
		return l[i], nil
	}
	return Entry{}, fs.ErrNotExist
}

// Remove deletes a file. It may be gone already.
func (t *Files) Remove(ctx context.Context, name string) error {
	if _, err := t.Stat(ctx, name); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	err := t.with(ctx, func(ctx context.Context, p place) error { return p.remove(ctx, name) })
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		folder, base := split(name)
		t.mu.Lock()
		t.changes++
		if l := t.folders[folder]; l != nil {
			delete(l.files, base)
		}
		t.mu.Unlock()
		return nil
	}
	return err
}
