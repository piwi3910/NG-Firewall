package platform

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
)

// moveVolumes gives the data of containers to their new names. Data that an earlier
// container of that name left behind is not lost: it gets the name that is free now.
// A container that still runs keeps its directories, whatever they are called.
func moveVolumes(dir string, entries []model.Renamed) error {
	// Companions have their data in that of the container, and go by its name after
	// all of entries.
	first := slices.IndexFunc(entries, func(r model.Renamed) bool { return r.Collection == "containers" })
	if first < 0 {
		first = 0
	}
	before := moveCompanions(dir, entries[:first])
	return errors.Join(before, moveContainers(dir, entries), moveCompanions(dir, entries[first:]))
}

func moveCompanions(dir string, entries []model.Renamed) error {
	// Two can swap their names.
	var errs []error
	aside := map[string]string{}
	place := func(s string) string {
		container, companion, _ := strings.Cut(s, "/")
		return filepath.Join(dir, container, companionDir(companion))
	}
	for _, r := range entries {
		if r.Collection != model.CompanionList || r.Shared != "" {
			continue
		}
		wait := place(r.From) + ".renamed"
		if err := os.Rename(place(r.From), wait); err == nil {
			aside[place(r.To)] = wait
		} else if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for to, wait := range aside {
		// What an earlier companion of that name left gives way, but is not lost.
		if _, err := os.Lstat(to); err == nil {
			errs = append(errs, os.Rename(to, strings.TrimSuffix(wait, ".renamed")))
		}
		errs = append(errs, os.Rename(wait, to))
	}
	return errors.Join(errs...)
}

func moveContainers(dir string, entries []model.Renamed) error {
	var errs []error
	aside := map[string]string{} // new name to where its data waits
	for _, r := range entries {
		if r.Collection != "containers" || r.Shared != "" {
			continue
		}
		wait := filepath.Join(dir, ".renamed-"+r.From)
		if err := os.Rename(filepath.Join(dir, r.From), wait); err == nil {
			aside[r.To] = wait
		} else if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, r := range entries {
		wait, ok := aside[r.To]
		if !ok || r.Collection != "containers" {
			continue
		}
		to := filepath.Join(dir, r.To)
		if err := os.Rename(to, filepath.Join(dir, r.From)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, os.Rename(wait, to))
	}
	return errors.Join(errs...)
}

// Renamed keeps the data of a container that gets another name.
func (m *Manager) Renamed(entries []model.Renamed) {
	if err := moveVolumes(render.VolumesDir, entries); err != nil {
		slog.Error("the data of a container did not move to its new name", "error", err)
	}
}
