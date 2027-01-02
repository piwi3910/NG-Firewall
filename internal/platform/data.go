package platform

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// trash begins the names of what is being deleted. No container can have such a name.
const trash = ".deleted-"

const diskPrefix = "disk:"

// measured is what the files below a directory take.
type measured struct {
	size, used int64
	machine    bool
}

func (m *measured) add(o measured) {
	m.size, m.used, m.machine = m.size+o.size, m.used+o.used, m.machine || o.machine
}

func measure(dir string) measured {
	m := measured{machine: strings.HasPrefix(filepath.Base(dir), diskPrefix)}
	// Files come and go while a container runs, so errors do not matter.
	_ = filepath.WalkDir(dir, func(_ string, f fs.DirEntry, err error) error {
		if err == nil && f.Type().IsRegular() {
			if i, err := f.Info(); err == nil {
				m.size, m.used = m.size+i.Size(), m.used+machines.Taken(i)
			}
		}
		return nil
	})
	return m
}

// directoriesOf lists what the container or virtual machine called name uses in its
// directory, for each of the configurations.
func directoriesOf(name string, configs []model.Config) (used map[string]bool, known bool) {
	used = map[string]bool{}
	for _, c := range configs {
		x, v := lookup(c, name)
		known = known || x != nil || v != nil
		if x != nil {
			for _, d := range model.List(x.Volumes) {
				used[volumeDir(model.List(x.Volumes), d)] = true
			}
			for _, y := range model.Companions(*x) {
				used[companionDir(y.Name)] = true
			}
			for _, y := range programs(*x) {
				for _, d := range model.List(y.SharedDirectories) {
					used[sharedDir(d.Name)] = true
				}
			}
		}
		if v != nil {
			used[diskPrefix+model.MainDisk] = true
			for _, d := range model.List(v.Disks) {
				if model.Str(d.Profile) != "" {
					continue // it is on a NAS now, and what is here is left over
				}
				used[diskPrefix+d.Name] = true
			}
			if model.Str(v.Installer) != "" {
				used[diskPrefix+machines.Installer(*v)] = true
			}
		}
	}
	return used, known
}

// Data tells how much each container and virtual machine keeps in dir. What none of the
// configurations has is not in use, also if it is only a part, such as a disk.
func Data(dir string, configs ...model.Config) ([]api.ContainerData, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var out []api.ContainerData
	for _, e := range entries {
		if e.IsDir() && model.ContainerName(e.Name()) {
			out = append(out, DataOf(dir, e.Name(), configs...)...)
		}
	}
	return out, nil
}

// DataOf is Data for one name.
func DataOf(dir, name string, configs ...model.Config) []api.ContainerData {
	entries, err := os.ReadDir(filepath.Join(dir, name))
	if err != nil || !model.ContainerName(name) {
		return nil
	}
	used, known := directoriesOf(name, configs)
	var all measured
	var out []api.ContainerData
	say := func(part *string, m measured, inUse bool) {
		out = append(out, api.ContainerData{Name: name, Part: part, Bytes: m.size, UsedBytes: m.used, Machine: m.machine, InUse: inUse})
	}
	for _, e := range entries {
		p := filepath.Join(dir, name, e.Name())
		if known && e.IsDir() && !used[e.Name()] {
			say(model.Ptr(e.Name()), measure(p), false)
			continue
		}
		all.add(measure(p))
	}
	say(nil, all, known)
	return out
}

// HasData reports whether a container of that name left something behind.
func HasData(name string) bool {
	_, err := os.Stat(filepath.Join(render.VolumesDir, name))
	return err == nil
}

// DeleteData removes what the container or virtual machine called name kept in dir, or
// only a part of it.
func DeleteData(dir, name, part string) error {
	if !model.ContainerName(name) || part != "" && (part != filepath.Base(part) || part == "." || part == "..") {
		return fs.ErrNotExist
	}
	// The name is free at once, also for a new one. Large files take a moment more.
	gone := filepath.Join(dir, trash+rand.Text())
	at := filepath.Join(dir, name, part)
	err := os.Rename(at, gone)
	if errors.Is(err, unix.EDQUOT) || errors.Is(err, unix.ENOSPC) {
		// Once containers used all their room, not even a rename fits. Deleting does.
		return os.RemoveAll(at)
	}
	if err != nil {
		return err
	}
	return os.RemoveAll(gone)
}

// emptyTrash goes on with what was being deleted when the firewall stopped.
func emptyTrash(dir string) {
	l, _ := filepath.Glob(filepath.Join(dir, trash+"*"))
	for _, p := range l {
		if err := os.RemoveAll(p); err != nil {
			slog.Warn("deleted data is still there", "error", err)
		}
	}
}

// oldInstallers deletes what machines of c were installed from and no longer have. It can
// be downloaded again.
func oldInstallers(dir string, c model.Config) {
	for _, x := range model.Machines(c) {
		l, _ := filepath.Glob(machines.Dir(dir, x.Name, model.InstallerDisk+"-*"))
		for _, p := range l {
			own := []string{model.MainDisk, machines.Installer(x)}
			for _, d := range model.List(x.Disks) {
				own = append(own, d.Name)
			}
			part := filepath.Base(p)
			if slices.Contains(own, strings.TrimPrefix(part, diskPrefix)) {
				continue
			}
			if err := DeleteData(dir, x.Name, part); err != nil {
				slog.Warn("an installer that is no longer used stays", "machine", x.Name, "error", err)
			}
		}
	}
}
