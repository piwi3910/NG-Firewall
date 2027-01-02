package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

const (
	gb = 1 << 30
	// indexFile tells which directory belongs to which disk. It is next to them, so that it
	// is still right after the firewall was installed again.
	indexFile = ".kuvryn-guard.json"
	// trash begins the name of what is being deleted.
	trash = ".deleted-"
	// image is the file that KubeVirt wants in the directory of a disk, and machineUser
	// who runs virtual machines there.
	image       = "disk.img"
	machineUser = 107
)

// request is what a helper is asked.
type request struct {
	Base    string
	Folder  string
	Profile string
	Target  string
	Share   bool
	Disks   []storage.Disk
	Bound   map[string]string // the disks that are mounted already, and where they are
	Disk    string
}

type answer struct {
	Error  string          `json:"error,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
}

type checked struct{ Size, Free int64 }

type served struct {
	checked
	Disks []servedDisk
}

type servedDisk struct {
	storage.DiskState
	Mounted bool // just now
}

// entry is a disk in the index.
type entry struct {
	// Profile tells the disks of two firewalls apart that use the same folder by mistake.
	Profile  string `json:"profile"`
	Workload string `json:"workload"`
	Path     string `json:"path"`
	Machine  bool   `json:"machine,omitempty"`
	// Place is its directory in the folder, or the volume of TrueNAS.
	Place string `json:"place"`
	// Context is what TrueNAS said about the volume.
	Context map[string]string `json:"context,omitempty"`
	SizeGb  int               `json:"sizeGb,omitempty"`
}

// index has the disks by their number.
type index map[string]entry

// find returns what belongs to x. A disk that was deleted only on the firewall is taken
// over by another one of the same container, like its volumes on the firewall.
func (l index) find(x storage.Disk, profile string, used func(id string) bool) (id string, ok bool) {
	if e, ok := l[x.ID]; ok && e.Profile == profile {
		return x.ID, true
	}
	for id, e := range l {
		if e.Profile == profile && e.Workload == x.Workload && e.Path == title(x) && e.Machine == x.Machine && !used(id) {
			return id, true
		}
	}
	return "", false
}

// title is how people know a disk within its container.
func title(x storage.Disk) string {
	if x.Part != "" {
		return x.Part + ":" + x.Path
	}
	return x.Path
}

// Helper does one thing with files, as a process of its own.
func Helper(what string, in io.Reader, out io.Writer) error {
	var r request
	if err := json.NewDecoder(in).Decode(&r); err != nil {
		return err
	}
	var result any
	var err error
	switch what {
	case "check":
		result, err = check(r.Base)
	case "serve":
		result, err = serve(r)
	case "image":
		err = prepareImage(r.Base, r.Disks[0], false)
	case "delete":
		err = remove(r)
	case "purge":
		err = purge(r)
	default:
		return fmt.Errorf("%q is not known", what)
	}
	var a answer
	if err != nil {
		a.Error = err.Error()
	} else if a.Result, err = json.Marshal(result); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(a)
}

func check(base string) (checked, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(base, &s); err != nil {
		return checked{}, explainFile(err)
	}
	return checked{int64(s.Blocks) * int64(s.Bsize), int64(s.Bavail) * int64(s.Bsize)}, nil
}

// explainFile says what an error of a file on a share means for whoever runs the NAS.
func explainFile(err error) error {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return errors.New("the firewall may not write there. Let root of the firewall, or the user of the profile, write to this folder on the storage system")
	case errors.Is(err, syscall.EROFS):
		return errors.New("the share is read-only")
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return errors.New("the storage system is full")
	case errors.Is(err, syscall.ESTALE):
		return errors.New("the share is not the same any more, and is connected again")
	}
	return err
}

// readIndex opens the folder of the profile. A link in it can lead to another place on
// the share, but never out of it.
func readIndex(r request) (*os.Root, index, error) {
	root, err := os.OpenRoot(r.Base)
	if err != nil {
		return nil, nil, explainFile(err)
	}
	defer root.Close()
	if r.Folder != "." {
		if err := root.MkdirAll(r.Folder, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, nil, explainFile(err)
		}
	}
	dir, err := root.OpenRoot(r.Folder)
	if err != nil {
		return nil, nil, explainFile(err)
	}
	l := index{}
	b, err := dir.ReadFile(indexFile)
	if err == nil {
		err = json.Unmarshal(b, &l)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = writeIndex(dir, l)
	}
	if err != nil {
		dir.Close()
		return nil, nil, fmt.Errorf("the list of disks in %s: %w", indexFile, explainFile(err))
	}
	return dir, l, nil
}

func writeIndex(dir *os.Root, l index) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	f, err := dir.OpenFile(indexFile+".new", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return dir.Rename(indexFile+".new", indexFile)
}

// wanted is the directory of a new disk: that of the container, and in it one for the
// path in the container.
func wanted(x storage.Disk) string {
	name := strings.NewReplacer("/", "_", ":", "_").Replace(strings.Trim(title(x), "/"))
	return path.Join(x.Workload, name)
}

// serve mounts the disks, and makes the directories for those that are new.
func serve(r request) (served, error) {
	out := served{}
	dir, all, err := readIndex(r)
	if err != nil {
		return out, err
	}
	defer dir.Close()
	if out.checked, err = check(r.Base); err != nil {
		return out, err
	}
	used := func(id string) bool {
		return slices.ContainsFunc(r.Disks, func(x storage.Disk) bool { return x.ID == id })
	}
	changed := false
	for _, x := range r.Disks {
		if x.Folder != "" {
			continue
		}
		id, ok := all.find(x, r.Profile, used)
		if !ok && x.Off {
			continue
		}
		e := all[id]
		if !ok {
			e = entry{Place: wanted(x)}
			for n := 2; ; n++ {
				_, err := dir.Lstat(e.Place)
				if errors.Is(err, fs.ErrNotExist) {
					break
				} else if err != nil {
					return out, explainFile(err)
				}
				e.Place = fmt.Sprintf("%s-%d", wanted(x), n)
			}
			if err := dir.MkdirAll(e.Place, 0o755); err != nil {
				return out, explainFile(err)
			}
		}
		e.Profile, e.Workload, e.Path, e.Machine = r.Profile, x.Workload, title(x), x.Machine
		if old, same := all[x.ID]; !same || id != x.ID || old.Workload != e.Workload || old.Path != e.Path {
			delete(all, id)
			all[x.ID], changed = e, true
		}
	}
	if changed {
		if err := writeIndex(dir, all); err != nil {
			return out, explainFile(err)
		}
	}
	base, err := os.OpenRoot(r.Base)
	if err != nil {
		return out, explainFile(err)
	}
	defer base.Close()
	for _, x := range r.Disks {
		s := servedDisk{DiskState: stateOf(x, "")}
		s.Path = title(x)
		e, ours := all[x.ID]
		switch {
		case x.Folder != "":
			s.Place = strings.Trim(path.Clean("/"+x.Folder), "/")
		case ours:
			s.Place = path.Join(r.Folder, e.Place)
		}
		if !x.Off {
			if s.Mounted, err = bind(r, base, x, s.Place); err != nil {
				s.Message = sentence(err.Error())
			} else {
				s.Ready = true
			}
		}
		out.Disks = append(out.Disks, s)
	}
	for id, e := range all {
		if e.Profile == r.Profile && !used(id) {
			out.Disks = append(out.Disks, servedDisk{DiskState: storage.DiskState{ID: id, Workload: e.Workload, Path: e.Path, Machine: e.Machine, Place: path.Join(r.Folder, e.Place)}})
		}
	}
	slices.SortStableFunc(out.Disks, func(a, b servedDisk) int {
		return strings.Compare(a.Workload+"\x00"+a.Path, b.Workload+"\x00"+b.Path)
	})
	return out, nil
}

// bind mounts the directory at place where containers look for it. It opens the directory
// first, so nobody can put a link there meanwhile that leads to the files of the firewall.
func bind(r request, base *os.Root, x storage.Disk, place string) (bool, error) {
	f, err := base.Open(place)
	if errors.Is(err, fs.ErrNotExist) && x.Folder != "" {
		return false, fmt.Errorf("there is no folder %s in the share", x.Folder)
	} else if errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("the folder %s is gone. Put it back on the storage system, or delete the disk here and add it again", place)
	} else if err != nil {
		return false, explainFile(err)
	}
	defer f.Close()
	if i, err := f.Stat(); err != nil {
		return false, explainFile(err)
	} else if !i.IsDir() {
		return false, fmt.Errorf("%s is not a folder", place)
	} else if r.Share && x.Folder == "" && i.Mode().Perm() != 0o777 {
		// A NAS often makes another user of root, who could not write otherwise.
		if err := f.Chmod(0o777); err != nil && !errors.Is(err, fs.ErrPermission) {
			return false, explainFile(err)
		}
	}
	from := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	if x.Machine {
		if err := prepareImage(from, x, r.Share); err != nil {
			return false, err
		}
	}
	at := filepath.Join(r.Target, x.ID)
	if old, ok := r.Bound[x.ID]; ok && old == place {
		return false, nil
	} else if ok {
		unmount(at)
	}
	if err := os.MkdirAll(at, 0o700); err != nil {
		return false, err
	}
	if err := unix.Mount(from, at, "", unix.MS_BIND, ""); err != nil {
		return false, fmt.Errorf("the folder %s cannot be mounted: %w", place, err)
	}
	return true, nil
}

// prepareImage makes the disk of a virtual machine in dir, or makes it larger.
func prepareImage(dir string, x storage.Disk, share bool) error {
	size := int64(x.SizeGb) * gb
	f, err := os.OpenFile(filepath.Join(dir, image), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return explainFile(err)
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return explainFile(err)
	}
	if i.Size() < size {
		s, err := check(dir)
		if err != nil {
			return err
		}
		if s.Free < size-i.Size() {
			return fmt.Errorf("there is no room for a disk of %d GB. %d GB are free", x.SizeGb, s.Free/gb)
		}
		if err := f.Truncate(size); err != nil {
			return explainFile(err)
		}
	}
	err = errors.Join(os.Chown(dir, machineUser, machineUser), f.Chown(machineUser, machineUser))
	if err != nil && share {
		return errors.New("the storage system does not let the firewall set the owner of the disk. For virtual machines, map root to root for this share (no_root_squash)")
	}
	return err
}

// remove gives a disk another name and forgets it.
func remove(r request) error {
	dir, all, err := readIndex(r)
	if err != nil {
		return err
	}
	defer dir.Close()
	e, ok := all[r.Disk]
	if !ok || e.Profile != r.Profile {
		return errors.New("there is no such disk")
	}
	if err := dir.Rename(e.Place, trash+r.Disk); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return explainFile(err)
	}
	delete(all, r.Disk)
	// That of the container goes with its last disk. It is not empty otherwise.
	_ = dir.Remove(path.Dir(e.Place))
	return writeIndex(dir, all)
}

func purge(r request) error {
	dir, _, err := readIndex(r)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.RemoveAll(trash + r.Disk)
}
