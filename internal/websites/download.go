package websites

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Source is where the lists are, with %s for the name of the category.
const Source = "https://dbl.ipfire.org/lists/%s/domains.txt"

const (
	every = 12 * time.Hour
	// The makers ask for one download in an hour at most.
	again = time.Hour
	// retry is for when nobody answered, such as before the internet is up.
	retry    = 2 * time.Minute
	maxBytes = 128 << 20
	maxNames = 5_000_000
)

type progress struct {
	Updated  time.Time `json:"updated"` // last found to be current
	Asked    time.Time `json:"asked"`   // last answer of the server
	Tag      string    `json:"tag,omitempty"`
	Modified string    `json:"modified,omitempty"`
	Names    int       `json:"names"`
	next     time.Time
	err      string
}

// Manager keeps the lists that the running configuration needs up to date. It
// is an engine.Follower.
type Manager struct {
	dir, source string
	client      *http.Client
	kick        chan struct{}

	mu      sync.Mutex
	filters []Filter
	state   map[string]*progress
}

// New returns a manager that keeps lists in dir.
func New(dir, source string) *Manager {
	m := &Manager{dir: dir, source: source, client: &http.Client{Timeout: 5 * time.Minute}, kick: make(chan struct{}, 1), state: map[string]*progress{}}
	if b, err := os.ReadFile(m.file()); err == nil {
		if err := json.Unmarshal(b, &m.state); err != nil {
			m.state = map[string]*progress{}
		}
	}
	return m
}

func (m *Manager) file() string { return filepath.Join(m.dir, "state.json") }

// Filters returns the web filters of c, in the order in which the rules count
// them.
func Filters(c model.Config) []Filter {
	out := []Filter{}
	for _, f := range model.List(c.WebFilters) {
		x := Filter{Name: f.Name, Block: model.List(f.Block), Allow: model.List(f.Allow), OnlyAllowed: model.Bool(f.OnlyAllowed),
			StopUnnamed: f.Unnamed != nil && *f.Unnamed == api.WebFilterUnnamedBlock}
		for _, k := range model.List(f.Categories) {
			x.Categories = append(x.Categories, string(k))
		}
		out = append(out, x)
	}
	return out
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.filters = Filters(c)
	m.mu.Unlock()
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (m *Manager) used() []string {
	var out []string
	for _, f := range m.filters {
		out = append(out, f.Categories...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Run downloads until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		m.mu.Lock()
		used := m.used()
		m.mu.Unlock()
		for _, c := range used {
			if ctx.Err() == nil && m.due(c, time.Now()) {
				m.update(ctx, c)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.kick:
		}
	}
}

func (m *Manager) due(category string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.state[category]
	if p == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(m.dir, category)); err != nil {
		p.Tag, p.Modified, p.Updated = "", "", time.Time{}
	}
	if now.Before(p.next) && p.next.Sub(now) <= again { // the clock may have jumped
		return false
	}
	return now.Sub(p.Updated).Abs() >= every && now.Sub(p.Asked).Abs() >= again
}

func (m *Manager) update(ctx context.Context, category string) {
	m.mu.Lock()
	p := progress{}
	if old := m.state[category]; old != nil {
		p = *old
	}
	m.mu.Unlock()
	answered, err := m.fetch(ctx, category, &p)
	now := time.Now()
	p.err, p.next = "", time.Time{}
	if answered {
		p.Asked = now
	}
	if err == nil {
		p.Updated = now
	} else {
		if ctx.Err() != nil {
			return
		}
		p.err, p.next = err.Error(), now.Add(retry)
		slog.Warn("cannot download a list of websites", "list", category, "error", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state[category] = &p
	if b, err := json.Marshal(m.state); err == nil {
		if err := write(m.file(), func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
			slog.Error("cannot note which lists of websites are here", "error", err)
		}
	}
}

// fetch downloads a list when it changed. answered says that the server did.
func (m *Manager) fetch(ctx context.Context, category string, p *progress) (answered bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf(m.source, category), nil)
	if err != nil {
		return false, err
	}
	if p.Tag != "" {
		req.Header.Set("If-None-Match", p.Tag)
	}
	if p.Modified != "" {
		req.Header.Set("If-Modified-Since", p.Modified)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return true, nil
	case http.StatusOK:
	default:
		return true, fmt.Errorf("download failed: %s", resp.Status)
	}
	hashes, err := read(resp.Body)
	if err != nil {
		return true, err
	}
	err = write(filepath.Join(m.dir, category), func(w io.Writer) error {
		if _, err := io.WriteString(w, magic); err != nil {
			return err
		}
		return binary.Write(w, binary.BigEndian, hashes)
	})
	if err == nil {
		p.Names, p.Tag, p.Modified = len(hashes), resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	}
	return true, err
}

var nameRE = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)

// read returns the sorted hashes of the names in a list, one in each line.
func read(r io.Reader) ([]uint64, error) {
	body := &io.LimitedReader{R: r, N: maxBytes}
	var out []uint64
	lines, wrong := 0, 0
	sc := bufio.NewScanner(body)
	for sc.Scan() {
		s, _, _ := strings.Cut(sc.Text(), "#")
		if s = Clean(s); s == "" {
			continue
		}
		if lines++; !nameRE.MatchString(s) {
			wrong++
			continue
		}
		out = append(out, hash(s))
	}
	switch {
	case sc.Err() != nil:
		return nil, fmt.Errorf("download failed: %w", sc.Err())
	case body.N <= 0 || len(out) > maxNames:
		return nil, errors.New("the list is too long")
	case len(out) == 0 || wrong > lines/10:
		return nil, errors.New("the answer is not a list of websites")
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// write replaces a file at once, so readers never see half of it.
func write(path string, content func(io.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	w := bufio.NewWriter(f)
	err = errors.Join(content(w), w.Flush(), f.Chmod(0o644), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// in looks into the file of a category. kvguardd is asked rarely, so it does not
// keep the lists in memory.
func (m *Manager) in(category, host string) bool {
	f, err := os.Open(filepath.Join(m.dir, category))
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false
	}
	l, ok := open(f, st.Size())
	return ok && l.Has(host)
}

// Status tells which lists are here.
func (m *Manager) Status() []api.WebCategory {
	m.mu.Lock()
	defer m.mu.Unlock()
	used, out := m.used(), []api.WebCategory{}
	for _, c := range Categories {
		x := api.WebCategory{Name: c.Name, Title: c.Title, Description: c.Description, Used: slices.Contains(used, string(c.Name))}
		if p := m.state[string(c.Name)]; p != nil {
			p := *p
			if !p.Updated.IsZero() {
				x.Domains, x.Updated = &p.Names, &p.Updated
			}
			if p.err != "" && x.Used {
				x.Error = &p.err
			}
		}
		out = append(out, x)
	}
	return out
}

// Check tells what is known about a website and what each running filter does.
func (m *Manager) Check(site string) api.WebsiteCheck {
	site = Clean(site)
	m.mu.Lock()
	filters := m.filters
	m.mu.Unlock()
	out := api.WebsiteCheck{Site: site, Categories: []api.WebCategoryName{}}
	for _, c := range Categories {
		if m.in(string(c.Name), site) {
			out.Categories = append(out.Categories, c.Name)
		}
	}
	out.Filters = slices.Grow(out.Filters, len(filters))
	for _, f := range filters {
		blocked, reason := f.Judge(site, true, m.in)
		out.Filters = append(out.Filters, struct {
			Blocked bool   `json:"blocked"`
			Name    string `json:"name"`
			Reason  string `json:"reason"`
		}{blocked, f.Name, reason})
	}
	return out
}

// Why tells why a filter blocked host.
func (m *Manager) Why(filter, host string) string {
	m.mu.Lock()
	filters := m.filters
	m.mu.Unlock()
	for _, f := range filters {
		if f.Name == filter {
			if blocked, reason := f.Judge(host, true, m.in); blocked {
				return reason
			}
			if host == "" {
				return ReasonUnnamed
			}
		}
	}
	return ""
}
