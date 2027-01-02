// Package changes keeps the changes of the configuration that programs, AI agents and
// users asked for, until a person applies or rejects them.
//
// A request is a list of commands, and what they do is worked out here. Whoever
// approves sees exactly that, and nothing else is committed.
package changes

import (
	"errors"
	"io/fs"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	maxOpen  = 50  // of one caller
	maxKept  = 500 // of all
	keepDone = 90 * 24 * time.Hour
)

var (
	// ErrNotFound is returned for a request that does not exist.
	ErrNotFound = errors.New("there is no such change request")
	// ErrDecided is returned for a request that is not open any more.
	ErrDecided = errors.New("this change request was decided already")
	// ErrMany is returned when a caller has too many open requests.
	ErrMany = errors.New("there are 50 open change requests of yours already. Withdraw some, or wait until somebody decides")
)

// Book holds the requests.
type Book struct {
	path string
	mu   sync.Mutex
	kept struct {
		Last int                 `json:"last"`
		All  []api.ChangeRequest `json:"all"` // oldest first
	}
	// busy are those that are being applied now.
	busy map[int]bool
}

// Open returns the requests kept at path.
func Open(path string) *Book {
	b := &Book{path: path, busy: map[int]bool{}}
	if err := store.ReadJSON(path, &b.kept); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the change requests are unreadable", "error", err)
	}
	return b
}

// save writes the requests. The caller holds mu.
func (b *Book) save() error {
	now := time.Now()
	b.kept.All = slices.DeleteFunc(b.kept.All, func(r api.ChangeRequest) bool {
		return r.Decided != nil && now.Sub(*r.Decided) > keepDone
	})
	for i := 0; len(b.kept.All) > maxKept && i < len(b.kept.All); {
		if b.kept.All[i].State == api.ChangeRequestStateOpen {
			i++
			continue
		}
		b.kept.All = slices.Delete(b.kept.All, i, i+1)
	}
	return store.WriteJSON(b.path, b.kept)
}

func same(r api.ChangeRequest, user, token string) bool {
	return r.User == user && model.Str(r.Token) == token
}

// Add keeps a new request and gives it a number.
func (b *Book) Add(r api.ChangeRequest) (api.ChangeRequest, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	open := 0
	for _, o := range b.kept.All {
		if o.State == api.ChangeRequestStateOpen && same(o, r.User, model.Str(r.Token)) {
			open++
		}
	}
	if open >= maxOpen || len(b.kept.All) >= 2*maxKept {
		return r, ErrMany
	}
	b.kept.Last++
	r.Id, r.State, r.Created = b.kept.Last, api.ChangeRequestStateOpen, time.Now().UTC()
	b.kept.All = append(b.kept.All, r)
	return r, b.save()
}

// All returns the requests, the newest first.
func (b *Book) All() []api.ChangeRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := slices.Clone(b.kept.All)
	slices.Reverse(out)
	return out
}

// Get returns one request.
func (b *Book) Get(id int) (api.ChangeRequest, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if i := b.at(id); i >= 0 {
		return b.kept.All[i], nil
	}
	return api.ChangeRequest{}, ErrNotFound
}

func (b *Book) at(id int) int {
	return slices.IndexFunc(b.kept.All, func(r api.ChangeRequest) bool { return r.Id == id })
}

// Decide ends an open request. do runs first, without others deciding meanwhile, and
// its error leaves the request open.
func (b *Book) Decide(id int, do func(r *api.ChangeRequest) error) (api.ChangeRequest, error) {
	b.mu.Lock()
	i := b.at(id)
	switch {
	case i < 0:
		b.mu.Unlock()
		return api.ChangeRequest{}, ErrNotFound
	case b.kept.All[i].State != api.ChangeRequestStateOpen || b.busy[id]:
		b.mu.Unlock()
		return api.ChangeRequest{}, ErrDecided
	}
	r := b.kept.All[i]
	b.busy[id] = true
	b.mu.Unlock()

	err := do(&r) // a commit takes a while, and others can look meanwhile

	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.busy, id)
	if err != nil {
		return r, err
	}
	r.Decided = model.Ptr(time.Now().UTC())
	if i := b.at(id); i >= 0 {
		b.kept.All[i] = r
	}
	if err := b.save(); err != nil {
		slog.Error("a change request cannot be saved", "error", err)
	}
	return r, nil
}
