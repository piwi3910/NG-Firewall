package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

type move struct{ from, to string }

// moveVolumes gives the data of containers to their new names. Data that an earlier
// container of that name left behind is not lost: it gets a name that is free now.
// A container that still runs keeps its directories, whatever they are called. After
// an error, everything is where it was.
func moveVolumes(dir string, entries []model.Renamed) error {
	var containers, before, after []move
	for _, r := range entries {
		switch {
		case r.Shared != "":
		case r.Collection == "containers" || r.Collection == "virtualMachines":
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
	var done []move
	for _, l := range [][]move{before, containers, after} {
		if err := moveAll(l, &done); err != nil {
			errs := []error{err}
			for _, m := range slices.Backward(done) {
				errs = append(errs, os.Rename(m.to, m.from))
			}
			return errors.Join(errs...)
		}
	}
	return nil
}

// moveAll makes all moves as if at the same time, because names can be swapped and
// passed on. It adds each step to done.
func moveAll(moves []move, done *[]move) error {
	step := func(from, to string) error {
		err := os.Rename(from, to)
		if err == nil {
			*done = append(*done, move{from, to})
		}
		return err
	}
	source := map[string]string{} // by the new path
	leaves := map[string]bool{}
	for _, m := range moves {
		source[m.to], leaves[m.from] = m.from, true
	}
	all := slices.Clone(moves)
	for _, m := range moves {
		if leaves[m.to] {
			continue
		}
		// What somebody left there goes to the one name that nobody takes, which is
		// where the chain of new names begins.
		free := m.to
		for source[free] != "" {
			free = source[free]
		}
		all = append(all, move{m.to, free})
	}
	var waiting []move
	for _, m := range all {
		wait := filepath.Join(filepath.Dir(m.from), ".renamed-"+filepath.Base(m.from))
		if err := step(m.from, wait); err == nil {
			waiting = append(waiting, move{wait, m.to})
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, m := range waiting {
		if err := step(m.from, m.to); err != nil {
			return err
		}
	}
	return nil
}

// Renamed keeps the data of a container that gets another name. Without its data the
// container must not start, so an error refuses the new name. The engine then calls
// it once more with model.Back, when there is nothing left to take back.
func (m *Manager) Renamed(entries []model.Renamed) error { return m.follow(render.VolumesDir, entries) }

func (m *Manager) follow(dir string, entries []model.Renamed) error {
	m.mu.Lock()
	refused := m.refused
	m.refused = nil
	m.mu.Unlock()
	if refused != nil && reflect.DeepEqual(refused, entries) {
		return nil
	}
	if err := moveVolumes(dir, entries); err != nil {
		m.mu.Lock()
		m.refused = model.Back(entries)
		m.mu.Unlock()
		return fmt.Errorf("the data of a container did not move to its new name: %w", err)
	}
	return nil
}
