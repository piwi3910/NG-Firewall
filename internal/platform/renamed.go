package platform

import (
	"errors"
	"fmt"
	"io/fs"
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
	wait := func(name, to string) {
		at := filepath.Join(dir, ".renamed-"+name)
		if err := os.Rename(filepath.Join(dir, name), at); err == nil {
			aside[to] = at
		} else if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, r := range entries {
		if r.Collection != "containers" || r.Shared != "" {
			continue
		}
		wait(r.From, r.To)
		if free, ok := model.Freed(r.Collection, entries, r.To); ok {
			wait(r.To, free)
		}
	}
	for name, at := range aside {
		errs = append(errs, os.Rename(at, filepath.Join(dir, name)))
	}
	return errors.Join(errs...)
}

// Renamed keeps the data of a container that gets another name. Without its data the
// container must not start, so an error refuses the new name.
func (m *Manager) Renamed(entries []model.Renamed) error {
	if err := moveVolumes(render.VolumesDir, entries); err != nil {
		return fmt.Errorf("the data of a container did not move to its new name: %w", err)
	}
	return nil
}
