package server

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/changelog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
)

// GetChangelog says what is new, and what of it the person who asks has not seen.
func (s *Server) GetChangelog(ctx context.Context, _ api.GetChangelogRequestObject) (api.GetChangelogResponseObject, error) {
	text, err := os.ReadFile(s.Changelog)
	if err != nil && !errors.Is(err, os.ErrNotExist) { // only the package brings it
		return nil, err
	}
	s.desks.mu.Lock()
	all, err := s.desks.read()
	s.desks.mu.Unlock()
	if err != nil {
		return nil, err
	}
	out := api.Changelog{Version: s.version, Releases: []api.Release{}, Modules: []api.ModuleChanges{}}
	mine := all[from(ctx).Name]
	known := mine.Seen
	if known != "" {
		out.Seen = &known
	} else if s.Updates != nil {
		known = updatedFrom(s.Updates.Status(), s.version)
	}
	for _, r := range changelog.Parse(string(text)) {
		// The file can already have the next version.
		if changelog.Compare(r.Version, s.version) > 0 {
			continue
		}
		x := api.Release{Version: r.Version, Url: r.URL, Date: r.Date, Text: r.Text, Changes: []api.ReleaseChange{}, New: known != "" && changelog.Compare(r.Version, known) > 0}
		for _, c := range r.Changes {
			y := api.ReleaseChange{Text: c.Text}
			if c.URL != "" {
				y.Url = model.Ptr(c.URL)
			}
			x.Changes = append(x.Changes, y)
		}
		out.Releases = append(out.Releases, x)
	}
	for _, m := range changelog.Modules(s.Modules) {
		seen, before := mine.SeenModules[m.Name]
		x := api.ModuleChanges{Name: m.Name, Title: update.ModuleTitle(m.Name), Version: m.Version, Url: m.URL, Time: m.Time, Seen: !m.Time.After(seen)}
		x.Changes = make([]api.ModuleChange, len(m.Changes))
		for i, c := range m.Changes {
			// Nobody knows which version somebody had who never looked.
			x.Changes[i] = api.ModuleChange{Text: c.Text, Url: c.URL, Time: c.Time, New: before && c.Time.After(seen)}
		}
		out.Modules = append(out.Modules, x)
	}
	return api.GetChangelog200JSONResponse(out), nil
}

// updatedFrom returns the version before the last update, for somebody who has
// seen no changes yet. On a new installation nothing is new, so it is empty.
func updatedFrom(u api.UpdateStatus, running string) string {
	if l := u.Last; l != nil && !l.Undone && l.Module == nil && !model.Bool(l.BaseOs) && l.Version == running {
		return l.From
	}
	return ""
}

// SetChangelogSeen remembers that the person who asks knows what is new.
func (s *Server) SetChangelogSeen(ctx context.Context, _ api.SetChangelogSeenRequestObject) (api.SetChangelogSeenResponseObject, error) {
	trial := s.Updates != nil && slices.ContainsFunc(s.Updates.Status().Systems, func(x api.InstalledSystem) bool { return x.State == api.InstalledSystemStateTrial })
	if err := s.desks.saw(from(ctx).Name, s.version, changelog.Modules(s.Modules), trial); err != nil {
		return nil, err
	}
	return api.SetChangelogSeen204Response{}, nil
}
