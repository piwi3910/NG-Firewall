package platform

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
)

// moveVolumes gives the data of containers to their new names. Data that an earlier
// container of that name left behind is not lost: it gets the name that is free now.
// A container that still runs keeps its directories, whatever they are called.
func moveVolumes(dir string, entries []model.Renamed) error {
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
