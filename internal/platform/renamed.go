package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
)

// moveVolumes gives the data of containers to their new names. Data that an earlier
// container of that name left behind is not lost: it gets a name that is free now.
// A container that still runs keeps its directories, whatever they are called.
func moveVolumes(dir string, entries []model.Renamed) error {
	var containers, before, after []move
	for _, r := range entries {
		switch {
		case r.Shared != "":
		case r.Collection == "containers":
			containers = append(containers, move{filepath.Join(dir, r.From), filepath.Join(dir, r.To)})
		case r.Collection == model.CompanionList:
			// Companions have their data in that of the container.
			place := func(s string) string {
				container, companion, _ := strings.Cut(s, "/")
				return filepath.Join(dir, container, companionDir(companion))
			}
			if x := (move{place(r.From), place(r.To)}); r.Undo {
				before = append(before, x)
			} else {
				after = append(after, x)
			}
		}
	}
	return errors.Join(moveAll(before), moveAll(containers), moveAll(after))
}

type move struct{ from, to string }

// moveAll makes all moves as if at the same time, because names can be swapped and
// passed on.
func moveAll(moves []move) error {
	var errs []error
	source := map[string]string{} // by the new path
	for _, m := range moves {
		source[m.to] = m.from
	}
	wait := func(path string) string { return filepath.Join(filepath.Dir(path), ".renamed-"+filepath.Base(path)) }
	staged := map[string]bool{}
	for _, m := range moves {
		if err := os.Rename(m.from, wait(m.from)); err == nil {
			staged[m.from] = true
		} else if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, m := range moves {
		if !staged[m.from] {
			continue
		}
		// What stands in the way goes to the one name that nobody takes, which is
		// where the chain of new names begins.
		free, seen := m.from, map[string]bool{}
		for source[free] != "" && !seen[free] {
			seen[free] = true
			free = source[free]
		}
		if err := os.Rename(m.to, free); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, os.Rename(wait(m.from), m.to))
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
