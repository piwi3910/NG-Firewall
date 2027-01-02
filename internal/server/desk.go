package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/changelog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// deskLimit is enough for dozens of dashboards full of cards.
	deskLimit = 64 << 10
	// People of an outside service are not in the configuration, so nothing
	// says when they are gone. Who saved longest ago makes room.
	deskPeople = 200
)

// desks remembers how each person arranged the web interface, next to the
// configuration. Each member of a cluster has its own file, because a copy from
// the first one would undo what people arranged on the other.
type desks struct {
	mu   sync.Mutex
	path string
}

type savedDesk struct {
	Saved time.Time `json:"saved"`
	Desk  api.Desk  `json:"desk"`
	// Seen is the newest version whose changes were shown.
	Seen string `json:"seen,omitempty"`
	// SeenModules says the same for our programs in modules, by the time of their
	// version. Their versions are commits, which have no order.
	SeenModules map[string]time.Time `json:"seenModules,omitempty"`
}

func (d *desks) read() (map[string]savedDesk, error) {
	all := map[string]savedDesk{}
	if err := store.ReadJSON(d.path, &all); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return all, nil
}

func (d *desks) set(name string, desk api.Desk, now time.Time) error {
	if b, err := json.Marshal(desk); err != nil {
		return err
	} else if len(b) > deskLimit {
		return fail(http.StatusRequestEntityTooLarge, "These are too many dashboards. Remove some cards first")
	}
	return d.change(name, func(s *savedDesk) { s.Saved, s.Desk = now, desk })
}

// saw remembers which changes somebody knows. It does not count as saving, so
// people who only sign in make room before those with dashboards.
func (d *desks) saw(name, version string, modules []changelog.Module, trial bool) error {
	return d.change(name, func(s *savedDesk) {
		for _, m := range modules {
			if m.Time.After(s.SeenModules[m.Name]) {
				if s.SeenModules == nil {
					s.SeenModules = map[string]time.Time{}
				}
				s.SeenModules[m.Name] = m.Time
			}
		}
		switch {
		case s.Seen == "" && trial:
			// Only once an update stays is it known which version was before, so
			// nothing was shown yet.
		case changelog.Known(s.Seen) && changelog.Compare(version, s.Seen) < 0:
			// Back on an earlier version. What came after it is known already.
		default:
			s.Seen = version
		}
	})
}

func (d *desks) change(name string, f func(*savedDesk)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	all, err := d.read()
	if err != nil {
		all = map[string]savedDesk{} // a damaged file must not stay forever
	}
	mine := all[name]
	f(&mine)
	all[name] = mine
	for len(all) > deskPeople {
		oldest := ""
		for n, s := range all {
			if oldest == "" || s.Saved.Before(all[oldest].Saved) {
				oldest = n
			}
		}
		delete(all, oldest)
	}
	return store.WriteJSON(d.path, all)
}

// RenamedDesks follows new names of the users and of the interfaces on their cards.
func (s *Server) RenamedDesks(names []model.Renamed) {
	d := s.desks
	d.mu.Lock()
	defer d.mu.Unlock()
	all, err := d.read()
	if err != nil {
		return // the next one who saves starts anew
	}
	changed := model.Move(all, "users", names)
	for _, x := range all {
		for _, board := range model.List(x.Desk.Dashboards) {
			for _, c := range board.Cards {
				if c.Options == nil {
					continue
				}
				for _, r := range names {
					if r.Collection == "interfaces" && r.Shared == "" && (*c.Options)["interface"] == r.From {
						(*c.Options)["interface"] = r.To
						changed = true
						break // names can swap
					}
				}
			}
		}
	}
	if changed {
		if err := store.WriteJSON(d.path, all); err != nil {
			slog.Error("the dashboards do not follow the new names", "error", err)
		}
	}
}

func newDesks(dir string) *desks { return &desks{path: filepath.Join(dir, "desks.json")} }

// GetDesk returns the dashboards of the person who asks.
func (s *Server) GetDesk(ctx context.Context, _ api.GetDeskRequestObject) (api.GetDeskResponseObject, error) {
	s.desks.mu.Lock()
	defer s.desks.mu.Unlock()
	all, err := s.desks.read()
	if err != nil {
		return nil, err
	}
	return api.GetDesk200JSONResponse(all[from(ctx).Name].Desk), nil
}

// SetDesk saves the dashboards of the person who asks.
func (s *Server) SetDesk(ctx context.Context, r api.SetDeskRequestObject) (api.SetDeskResponseObject, error) {
	for _, d := range model.List(r.Body.Dashboards) {
		// The decoder does not ask for it, and the web interface can't draw a dashboard without.
		if d.Cards == nil || d.Id == "" {
			return nil, fail(http.StatusBadRequest, "A dashboard needs an id and a list of cards, which can be empty")
		}
	}
	if err := s.desks.set(from(ctx).Name, *r.Body, time.Now()); err != nil {
		return nil, err
	}
	return api.SetDesk204Response{}, nil
}
