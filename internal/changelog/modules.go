package changelog

import (
	"path/filepath"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Module is a program of our own that runs in a module, with its history.
// packaging/changes.py writes it into the package of the module.
type Module struct {
	Name    string         `json:"-"`
	Version string         `json:"version"` // a commit
	Time    time.Time      `json:"time"`
	URL     string         `json:"url"`
	Changes []ModuleChange `json:"changes"`
}

// ModuleChange is a pull request of the program.
type ModuleChange struct {
	Text string    `json:"text"`
	URL  string    `json:"url"`
	Time time.Time `json:"time"`
}

// Modules reads the lists in a directory. A module without one, such as
// Suricata, is not ours. An unreadable list is left out, because it is only
// for reading.
func Modules(dir string) []Module {
	files, _ := filepath.Glob(filepath.Join(dir, "*.changes")) // the pattern is right
	var all []Module
	for _, f := range files {
		var m Module
		if store.ReadJSON(f, &m) == nil && m.Version != "" {
			m.Name = filepath.Base(f[:len(f)-len(".changes")])
			all = append(all, m)
		}
	}
	slices.SortFunc(all, func(a, b Module) int { return b.Time.Compare(a.Time) })
	return all
}
