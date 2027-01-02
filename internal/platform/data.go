package platform

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Data tells how much each container keeps in dir, also those that are gone.
func Data(dir string) (map[string]int64, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, e := range entries {
		if !e.IsDir() || !model.ContainerName(e.Name()) {
			continue
		}
		out[e.Name()] = 0
		// Files come and go while a container runs, so errors do not matter.
		_ = filepath.WalkDir(filepath.Join(dir, e.Name()), func(_ string, f fs.DirEntry, err error) error {
			if err == nil && f.Type().IsRegular() {
				if i, err := f.Info(); err == nil {
					out[e.Name()] += i.Size()
				}
			}
			return nil
		})
	}
	return out, nil
}

// HasData reports whether a container of that name left something behind.
func HasData(name string) bool {
	_, err := os.Stat(filepath.Join(render.VolumesDir, name))
	return err == nil
}

// DeleteData removes what the container called name kept in dir.
func DeleteData(dir, name string) error {
	if !model.ContainerName(name) {
		return fs.ErrNotExist
	}
	p := filepath.Join(dir, name)
	if _, err := os.Lstat(p); err != nil {
		return err
	}
	return os.RemoveAll(p)
}
